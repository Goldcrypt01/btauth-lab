from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import bittensor as bt


def make_demo_app(receiver_ss58: str, trusted_senders: Mapping[str, int]):
    """Build a tiny reference ASGI endpoint with a trusted-sender registry.

    This app intentionally has no chain, wallet-file, or network dependency.
    The caller provides short-lived in-memory test identities and their trusted
    crypto schemes, just as a deployed service would load a registry snapshot.
    """
    trusted_sender_schemes = dict(trusted_senders)
    nonce_store = bt.http_auth.InMemoryNonceStore()

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            return

        body_parts: list[bytes] = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                break
            body_parts.append(message.get("body", b""))
            if not message.get("more_body", False):
                break
        raw_body = b"".join(body_parts)
        headers = {
            key.decode("latin-1"): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
        raw_path = scope.get("raw_path", scope["path"].encode("utf-8")).decode("ascii")
        query = scope.get("query_string", b"").decode("ascii")
        target = raw_path + ("?" + query if query else "")
        sender = next(
            (
                value
                for key, value in headers.items()
                if key.lower() == bt.http_auth.HEADER_HOTKEY.lower()
            ),
            None,
        )
        expected_crypto_type = trusted_sender_schemes.get(sender)
        if expected_crypto_type is None:
            await _respond(send, 401, {"error": "untrusted_sender"})
            return

        try:
            caller = bt.http_auth.verify(
                headers,
                raw_body,
                method=scope["method"],
                path=target,
                self_hotkey_ss58=receiver_ss58,
                expected_crypto_type=expected_crypto_type,
                nonce_store=nonce_store,
            )
        except bt.http_auth.AuthError as error:
            await _respond(send, 401, {"error": type(error).__name__})
            return

        # Routing uses the framework-decoded path, while authentication above
        # uses the original percent-encoded request target.
        if scope["path"] not in {"/generate", "/echo me"} or scope["method"].upper() != "POST":
            await _respond(send, 404, {"error": "route_not_found"})
            return
        try:
            payload = json.loads(raw_body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            await _respond(send, 400, {"error": "invalid_json"})
            return

        await _respond(
            send,
            200,
            {"ok": True, "caller": caller.hotkey_ss58, "echo": payload},
        )

    return app


async def _respond(send: Any, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json; charset=utf-8")],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})
