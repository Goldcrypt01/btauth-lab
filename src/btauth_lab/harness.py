from __future__ import annotations

import asyncio
import hashlib
import importlib.metadata
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote_to_bytes

import bittensor as bt

ASGIApp = Callable[..., Any]
_DENIED_STATUSES = {401, 403}


class _ASGIProtocolError(RuntimeError):
    """The application returned without a complete, valid ASGI response."""


@dataclass(frozen=True)
class Observation:
    status_code: int | None
    latency_ms: float
    error_type: str | None = None


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    description: str
    expected: str
    observed_statuses: list[int | None]
    latency_ms: list[float]
    passed: bool
    note: str = ""


@dataclass(frozen=True)
class AuditReport:
    schema_version: str
    tool_version: str
    bittensor_version: str
    generated_at_utc: str
    transport: str
    local_only: bool
    endpoint_path: str
    request_sha256: str
    cases: list[CaseResult]

    @property
    def passed(self) -> bool:
        return all(case.passed for case in self.cases)

    @property
    def summary(self) -> dict[str, int]:
        passed = sum(case.passed for case in self.cases)
        return {"passed": passed, "failed": len(self.cases) - passed, "total": len(self.cases)}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "bittensor_version": self.bittensor_version,
            "generated_at_utc": self.generated_at_utc,
            "transport": self.transport,
            "local_only": self.local_only,
            "endpoint_path": self.endpoint_path,
            "request_sha256": self.request_sha256,
            "summary": self.summary,
            "passed": self.passed,
            "cases": [asdict(case) for case in self.cases],
        }


def _version(package: str, fallback: str) -> str:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return fallback


def _scope_for_request(
    method: str, target: str, body: bytes, headers: Mapping[str, str]
) -> dict[str, Any]:
    """Build the same raw/decoded path split that an ASGI server exposes."""
    raw_path, decoded_path, query_string = _request_target_parts(target)
    supplied_headers = [
        (key.lower().encode("latin-1"), value.encode("latin-1")) for key, value in headers.items()
    ]
    reserved = {b"host", b"content-length"}
    supplied_headers = [(key, value) for key, value in supplied_headers if key not in reserved]
    raw_headers = [
        (b"host", b"btauth-lab.local"),
        (b"content-length", str(len(body)).encode("ascii")),
        *supplied_headers,
    ]
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": decoded_path,
        "raw_path": raw_path,
        "query_string": query_string,
        "root_path": "",
        "headers": raw_headers,
        "client": ("127.0.0.1", 49152),
        "server": ("btauth-lab.local", 80),
    }


def _request_target_parts(target: str) -> tuple[bytes, str, bytes]:
    """Validate and split the ASCII origin-form request target used by HTTP."""
    if not isinstance(target, str) or not target.startswith("/"):
        raise ValueError("target must be an origin-form request target beginning with '/'")
    if "#" in target:
        raise ValueError("target must not contain a URI fragment")
    if target.endswith("?"):
        raise ValueError("target must omit an empty trailing query marker")
    if any(ord(char) < 33 or ord(char) > 126 for char in target):
        raise ValueError(
            "target must use printable ASCII; percent-encode spaces and non-ASCII bytes"
        )
    if re.search(r"%(?![0-9A-Fa-f]{2})", target):
        raise ValueError("target contains an invalid percent escape")
    raw_path_text, separator, query_text = target.partition("?")
    try:
        decoded_path = unquote_to_bytes(raw_path_text).decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("percent-encoded path must decode to valid UTF-8 for ASGI") from error
    return (
        raw_path_text.encode("ascii"),
        decoded_path,
        query_text.encode("ascii") if separator else b"",
    )


async def _dispatch(
    app: ASGIApp,
    *,
    method: str,
    target: str,
    body: bytes,
    headers: Mapping[str, str],
    timeout_seconds: float,
) -> Observation:
    scope = _scope_for_request(method, target, body, headers)
    delivered = False
    response_status: int | None = None
    response_started = False
    response_completed = False

    async def receive() -> dict[str, Any]:
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal response_status, response_started, response_completed
        message_type = message.get("type")
        if message_type == "http.response.start":
            if response_started or response_completed:
                raise _ASGIProtocolError("duplicate or late http.response.start")
            status = message.get("status")
            headers = message.get("headers")
            if type(status) is not int or not 100 <= status <= 599:
                raise _ASGIProtocolError("http.response.start is missing a valid integer status")
            if not isinstance(headers, list) or any(
                not isinstance(header, tuple)
                or len(header) != 2
                or not all(isinstance(part, bytes) for part in header)
                for header in headers
            ):
                raise _ASGIProtocolError("http.response.start headers must be byte pairs")
            response_status = int(message["status"])
            response_started = True
        elif message_type == "http.response.body":
            if not response_started or response_completed:
                raise _ASGIProtocolError("http.response.body was sent out of order")
            if not isinstance(message.get("body", b""), bytes):
                raise _ASGIProtocolError("http.response.body body must be bytes")
            if not isinstance(message.get("more_body", False), bool):
                raise _ASGIProtocolError("http.response.body more_body must be boolean")
            if not message.get("more_body", False):
                response_completed = True
        else:
            raise _ASGIProtocolError(f"unsupported ASGI response message: {message_type!r}")

    started = time.perf_counter()
    try:
        await asyncio.wait_for(app(scope, receive, send), timeout=timeout_seconds)
    except asyncio.TimeoutError:
        return Observation(None, (time.perf_counter() - started) * 1000, "TimeoutError")
    except Exception as error:  # noqa: BLE001 - application errors belong in the report
        return Observation(None, (time.perf_counter() - started) * 1000, type(error).__name__)
    if not response_started or not response_completed:
        return Observation(None, (time.perf_counter() - started) * 1000, "ASGIProtocolError")
    return Observation(response_status, (time.perf_counter() - started) * 1000)


def _auth_headers(
    signer: Any,
    *,
    method: str,
    target: str,
    body: bytes,
    receiver_ss58: str,
    nonce_ns: int | None = None,
) -> dict[str, str]:
    return bt.http_auth.sign(
        signer,
        method=method,
        path=target,
        body=body,
        receiver_ss58=receiver_ss58,
        nonce_ns=nonce_ns,
    )


def _denied(observation: Observation) -> bool:
    return observation.status_code in _DENIED_STATUSES


def _case(
    case_id: str,
    description: str,
    expected: str,
    observations: list[Observation],
    passed: bool,
    note: str = "",
) -> CaseResult:
    return CaseResult(
        case_id=case_id,
        description=description,
        expected=expected,
        observed_statuses=[item.status_code for item in observations],
        latency_ms=[round(item.latency_ms, 3) for item in observations],
        passed=passed,
        note=note or "; ".join(item.error_type for item in observations if item.error_type),
    )


def _tampered_target(target: str) -> str:
    joiner = "&" if "?" in target else "?"
    return f"{target}{joiner}btauth_lab_probe=changed"


def _flip_signature(headers: dict[str, str]) -> dict[str, str]:
    altered = dict(headers)
    key = bt.http_auth.HEADER_SIGNATURE
    signature = altered[key]
    last = signature[-1]
    altered[key] = signature[:-1] + ("0" if last != "0" else "1")
    return altered


async def run_conformance_suite(
    app: ASGIApp,
    *,
    signer: Any,
    receiver_ss58: str,
    target: str = "/generate?prompt=alpha%20beta",
    body: bytes = b'{ "prompt" : "hello", "temperature" : 0 }',
    attacker_signer: Any | None = None,
    encoded_path_target: str | None = None,
    method_probe: bool = False,
    parse_order_probe: bool = False,
    timeout_seconds: float = 2.0,
) -> AuditReport:
    """Probe a local ASGI app with valid and adversarial btauth requests.

    ``signer`` must be a Bittensor-v11-compatible synchronous signer/keypair.
    The receiving app must already be configured with trusted sender schemes.
    The runner makes no sockets, chain connections, wallet-file writes, or paid
    API calls. The application itself is user code; run only code you trust.
    """
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if not isinstance(body, bytes):
        raise TypeError("body must be bytes so the exact signed payload is unambiguous")
    _request_target_parts(target)
    if encoded_path_target is not None:
        _request_target_parts(encoded_path_target)
    sender_address = getattr(signer, "ss58_address", None)
    if not sender_address:
        raise ValueError("signer must expose an ss58_address")
    if receiver_ss58 == sender_address:
        raise ValueError("sender and receiver must be different test identities")
    if attacker_signer is not None and attacker_signer.ss58_address in {
        sender_address,
        receiver_ss58,
    }:
        raise ValueError("attacker signer must be a distinct test identity")

    cases: list[CaseResult] = []
    base_headers = _auth_headers(
        signer, method="POST", target=target, body=body, receiver_ss58=receiver_ss58
    )

    valid = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=base_headers,
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "valid_signed_request",
            "A valid hotkey signature reaches the handler with the exact raw body and target.",
            "Configured success status (default demo: 200)",
            [valid],
            valid.status_code is not None and 200 <= valid.status_code < 300,
        )
    )

    unsigned = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers={},
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "unsigned_request_rejected",
            "Requests without btauth headers are rejected before handler success.",
            "HTTP 401 or 403",
            [unsigned],
            _denied(unsigned),
        )
    )

    if parse_order_probe:
        unsigned_invalid_body = await _dispatch(
            app,
            method="POST",
            target=target,
            body=b"{invalid-json",
            headers={},
            timeout_seconds=timeout_seconds,
        )
        cases.append(
            _case(
                "authentication_precedes_body_parsing",
                "An unsigned malformed body is rejected as unauthenticated before JSON parsing.",
                "HTTP 401 or 403, not a body-parser error",
                [unsigned_invalid_body],
                _denied(unsigned_invalid_body),
            )
        )

    mutated_body = body + b" "
    body_tampered = await _dispatch(
        app,
        method="POST",
        target=target,
        body=mutated_body,
        headers=_auth_headers(
            signer, method="POST", target=target, body=body, receiver_ss58=receiver_ss58
        ),
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "raw_body_tampering_rejected",
            "A signature over one byte sequence cannot authorize a changed body.",
            "HTTP 401 or 403",
            [body_tampered],
            _denied(body_tampered),
        )
    )

    changed_target = _tampered_target(target)
    target_tampered = await _dispatch(
        app,
        method="POST",
        target=changed_target,
        body=body,
        headers=_auth_headers(
            signer, method="POST", target=target, body=body, receiver_ss58=receiver_ss58
        ),
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "request_target_tampering_rejected",
            "A changed query string cannot reuse a signature for the original target.",
            "HTTP 401 or 403",
            [target_tampered],
            _denied(target_tampered),
        )
    )

    if method_probe:
        method_tampered = await _dispatch(
            app,
            method="GET",
            target=target,
            body=body,
            headers=_auth_headers(
                signer, method="POST", target=target, body=body, receiver_ss58=receiver_ss58
            ),
            timeout_seconds=timeout_seconds,
        )
        cases.append(
            _case(
                "http_method_tampering_rejected",
                "A signature for POST cannot be replayed as a different HTTP method.",
                "HTTP 401 or 403",
                [method_tampered],
                _denied(method_tampered),
                "Enable only where auth middleware runs before method routing.",
            )
        )

    wrong_receiver = (
        attacker_signer.ss58_address if attacker_signer is not None else "wrong-receiver"
    )
    receiver_headers = _auth_headers(
        signer, method="POST", target=target, body=body, receiver_ss58=receiver_ss58
    )
    receiver_headers[bt.http_auth.HEADER_RECEIVER] = wrong_receiver
    receiver_tampered = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=receiver_headers,
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "receiver_substitution_rejected",
            "A request addressed to another hotkey is not accepted by this receiver.",
            "HTTP 401 or 403",
            [receiver_tampered],
            _denied(receiver_tampered),
        )
    )

    stale_nonce = time.time_ns() - 60_000_000_000
    stale = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=_auth_headers(
            signer,
            method="POST",
            target=target,
            body=body,
            receiver_ss58=receiver_ss58,
            nonce_ns=stale_nonce,
        ),
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "stale_request_rejected",
            "A correctly signed request outside the freshness window is rejected.",
            "HTTP 401 or 403",
            [stale],
            _denied(stale),
        )
    )

    future_nonce = time.time_ns() + 60_000_000_000
    future = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=_auth_headers(
            signer,
            method="POST",
            target=target,
            body=body,
            receiver_ss58=receiver_ss58,
            nonce_ns=future_nonce,
        ),
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "future_request_rejected",
            "A signed request too far ahead of the server clock is rejected.",
            "HTTP 401 or 403",
            [future],
            _denied(future),
        )
    )

    bad_scheme_headers = _auth_headers(
        signer, method="POST", target=target, body=body, receiver_ss58=receiver_ss58
    )
    if getattr(signer, "crypto_type", bt.CRYPTO_SR25519) == bt.CRYPTO_SR25519:
        bad_scheme_headers[bt.http_auth.HEADER_CRYPTO] = "ed25519"
    else:
        bad_scheme_headers.pop(bt.http_auth.HEADER_CRYPTO, None)
    scheme_tampered = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=bad_scheme_headers,
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "trusted_scheme_substitution_rejected",
            "Changing the declared signature scheme cannot downgrade trusted verification.",
            "HTTP 401 or 403",
            [scheme_tampered],
            _denied(scheme_tampered),
        )
    )

    if attacker_signer is not None:
        unknown_sender = await _dispatch(
            app,
            method="POST",
            target=target,
            body=body,
            headers=_auth_headers(
                attacker_signer,
                method="POST",
                target=target,
                body=body,
                receiver_ss58=receiver_ss58,
            ),
            timeout_seconds=timeout_seconds,
        )
        cases.append(
            _case(
                "unknown_sender_fails_closed",
                "A valid signature from a sender absent from trusted configuration is rejected.",
                "HTTP 401 or 403",
                [unknown_sender],
                _denied(unknown_sender),
            )
        )

    fresh_nonce = time.time_ns()
    replay_headers = _auth_headers(
        signer,
        method="POST",
        target=target,
        body=body,
        receiver_ss58=receiver_ss58,
        nonce_ns=fresh_nonce,
    )
    replay_first = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=replay_headers,
        timeout_seconds=timeout_seconds,
    )
    replay_second = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=replay_headers,
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "duplicate_replay_rejected",
            "The first signed request succeeds and an identical replay is denied.",
            "First 2xx, second HTTP 401 or 403",
            [replay_first, replay_second],
            replay_first.status_code is not None
            and 200 <= replay_first.status_code < 300
            and _denied(replay_second),
        )
    )

    poison_nonce = time.time_ns()
    original_headers = _auth_headers(
        signer,
        method="POST",
        target=target,
        body=body,
        receiver_ss58=receiver_ss58,
        nonce_ns=poison_nonce,
    )
    invalid_signature = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=_flip_signature(original_headers),
        timeout_seconds=timeout_seconds,
    )
    legitimate_after_invalid = await _dispatch(
        app,
        method="POST",
        target=target,
        body=body,
        headers=original_headers,
        timeout_seconds=timeout_seconds,
    )
    cases.append(
        _case(
            "invalid_signature_does_not_poison_replay_store",
            "A bad signature is denied without consuming the valid sender's nonce.",
            "Invalid signature denied, original request succeeds",
            [invalid_signature, legitimate_after_invalid],
            _denied(invalid_signature)
            and legitimate_after_invalid.status_code is not None
            and 200 <= legitimate_after_invalid.status_code < 300,
        )
    )

    if encoded_path_target:
        encoded_path = await _dispatch(
            app,
            method="POST",
            target=encoded_path_target,
            body=body,
            headers=_auth_headers(
                signer,
                method="POST",
                target=encoded_path_target,
                body=body,
                receiver_ss58=receiver_ss58,
            ),
            timeout_seconds=timeout_seconds,
        )
        cases.append(
            _case(
                "percent_encoded_path_round_trip",
                "The wire-encoded path is preserved for signing and verification.",
                "Configured success status (default demo: 200)",
                [encoded_path],
                encoded_path.status_code is not None and 200 <= encoded_path.status_code < 300,
                "Configure a route whose decoded ASGI path matches the encoded target.",
            )
        )

    return AuditReport(
        schema_version="1.0",
        tool_version=_version("btauth-lab", "0.1.0"),
        bittensor_version=getattr(bt, "__version__", "unknown"),
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
        transport="in-process ASGI call; no TCP socket",
        local_only=True,
        endpoint_path=_request_target_parts(target)[1],
        request_sha256=hashlib.sha256(body).hexdigest(),
        cases=cases,
    )
