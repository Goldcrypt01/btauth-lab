from __future__ import annotations

import asyncio
import json
import secrets
import time

import bittensor as bt
import pytest
from bittensor.keyfiles import Keypair

from btauth_lab.demo_app import make_demo_app
from btauth_lab.harness import _auth_headers, _dispatch, _scope_for_request, run_conformance_suite
from btauth_lab.report import render_html


def temporary_keypair() -> Keypair:
    return Keypair.create_from_seed(secrets.token_bytes(32), crypto_type=bt.CRYPTO_SR25519)


async def test_full_btauth_v11_asgi_suite_passes():
    sender, receiver, attacker = temporary_keypair(), temporary_keypair(), temporary_keypair()
    report = await run_conformance_suite(
        make_demo_app(
            receiver.ss58_address,
            {sender.ss58_address: sender.crypto_type},
        ),
        signer=sender,
        receiver_ss58=receiver.ss58_address,
        attacker_signer=attacker,
        encoded_path_target="/echo%20me?probe=encoded%20path",
        method_probe=True,
        parse_order_probe=True,
    )

    assert report.passed
    assert report.summary == {"passed": 14, "failed": 0, "total": 14}
    assert report.local_only is True
    assert report.transport == "in-process ASGI call; no TCP socket"
    assert report.bittensor_version == "11.3.11"
    assert len(report.request_sha256) == 64
    assert all(case.observed_statuses for case in report.cases)


def test_scope_keeps_wire_path_encoded_and_framework_path_decoded():
    scope = _scope_for_request(
        "post",
        "/echo%20me?probe=one%20two",
        b"{}",
        {"X-Test": "value"},
    )
    assert scope["method"] == "POST"
    assert scope["raw_path"] == b"/echo%20me"
    assert scope["path"] == "/echo me"
    assert scope["query_string"] == b"probe=one%20two"
    assert (b"host", b"btauth-lab.local") in scope["headers"]
    assert (b"content-length", b"2") in scope["headers"]


@pytest.mark.parametrize(
    "target",
    [
        "http://example.test/path",
        "/route#fragment",
        "/bad%escape",
        "/with space",
        "/caf\N{LATIN SMALL LETTER E WITH ACUTE}",
        "/empty?",
    ],
)
def test_invalid_origin_form_request_targets_are_rejected(target: str):
    with pytest.raises(ValueError):
        _scope_for_request("GET", target, b"", {})


async def test_incomplete_asgi_response_is_reported_as_protocol_error():
    async def incomplete_app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [],
            }
        )

    observation = await _dispatch(
        incomplete_app,
        method="GET",
        target="/",
        body=b"",
        headers={},
        timeout_seconds=0.1,
    )
    assert observation.status_code is None
    assert observation.error_type == "ASGIProtocolError"


async def test_demo_apps_isolate_trust_policy_and_replay_state():
    sender, other_sender, receiver = (
        temporary_keypair(),
        temporary_keypair(),
        temporary_keypair(),
    )
    app_one = make_demo_app(receiver.ss58_address, {sender.ss58_address: sender.crypto_type})
    app_two = make_demo_app(receiver.ss58_address, {sender.ss58_address: sender.crypto_type})
    app_other = make_demo_app(
        receiver.ss58_address,
        {other_sender.ss58_address: other_sender.crypto_type},
    )
    target = "/generate?prompt=isolated"
    body = b'{"prompt":"isolated"}'
    headers = _auth_headers(
        sender,
        method="POST",
        target=target,
        body=body,
        receiver_ss58=receiver.ss58_address,
        nonce_ns=time.time_ns(),
    )

    first = await _dispatch(
        app_one,
        method="POST",
        target=target,
        body=body,
        headers=headers,
        timeout_seconds=0.1,
    )
    same_nonce_on_another_app = await _dispatch(
        app_two,
        method="POST",
        target=target,
        body=body,
        headers=headers,
        timeout_seconds=0.1,
    )
    replay_on_first_app = await _dispatch(
        app_one,
        method="POST",
        target=target,
        body=body,
        headers=headers,
        timeout_seconds=0.1,
    )
    sender_against_other_policy = await _dispatch(
        app_other,
        method="POST",
        target=target,
        body=body,
        headers=headers,
        timeout_seconds=0.1,
    )

    assert first.status_code == 200
    assert same_nonce_on_another_app.status_code == 200
    assert replay_on_first_app.status_code == 401
    assert sender_against_other_policy.status_code == 401


def test_html_report_escapes_case_text():
    sender, receiver = temporary_keypair(), temporary_keypair()
    app = make_demo_app(receiver.ss58_address, {sender.ss58_address: sender.crypto_type})
    report = asyncio.run(
        run_conformance_suite(
            app,
            signer=sender,
            receiver_ss58=receiver.ss58_address,
        )
    )
    html = render_html(report)
    assert "BTAUTH Lab" in html
    assert "<script>" not in html
    parsed = json.loads(json.dumps(report.to_dict()))
    assert parsed["summary"]["total"] == 10


async def test_timeout_is_reported_as_a_failed_baseline():
    sender, receiver = temporary_keypair(), temporary_keypair()
    app = make_demo_app(receiver.ss58_address, {sender.ss58_address: sender.crypto_type})

    async def blocked(scope, receive, send):
        await asyncio.sleep(0.02)
        await app(scope, receive, send)

    report = await run_conformance_suite(
        blocked,
        signer=sender,
        receiver_ss58=receiver.ss58_address,
        timeout_seconds=0.001,
    )
    assert not report.passed
    assert report.cases[0].observed_statuses == [None]
    assert report.cases[0].note == "TimeoutError"
