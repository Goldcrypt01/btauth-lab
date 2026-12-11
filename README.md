# BTAUTH Lab

**A local conformance and adversarial test runner for Bittensor v11 `btauth/1` HTTP integrations.**

Bittensor 11 provides hotkey request signing and verification, but leaves the HTTP server and client to subnet developers. BTAUTH Lab exercises the seam where bugs often enter: the actual ASGI request path, raw body bytes, receiver binding, freshness, trusted crypto scheme, and replay handling. It calls the real `bittensor.http_auth` implementation; it does not reimplement Bittensor cryptography.

## Why this exists

Bittensor 11 removed the old `Axon`, `Dendrite`, and `Synapse` networking stack, as described in the [official migration guide](https://www.bittensor.com/docs/migration). Developers now bring their own HTTP framework and use `bittensor.http_auth.sign` and `verify` for hotkey identity. The [SDK testing guide](https://www.bittensor.com/docs/internals/sdk-tests) covers unit tests for those functions; this project adds a local application-boundary check for ASGI handlers, including decoded-versus-wire paths and raw-body handling.

This is a **Track 2: Developer Tools & Infrastructure** project for the [2026 Bittensor Global Hackathon](https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon). The hackathon lists testing frameworks and local network simulation among its developer-tool examples. BTAUTH Lab focuses on the v11 service-auth boundary rather than emulating Subtensor or reproducing Yuma Consensus.

## Quick start

Requires Python 3.10–3.14 and `uv`. The prototype pins Bittensor SDK 11.3.11 and includes a lockfile.

```bash
uv sync --locked --extra test
uv run btauth-lab demo
uv run pytest
```

The demo writes a machine-readable `build/btauth-lab/report.json` and a self-contained `build/btauth-lab/report.html`. The report records status codes and timings, plus a SHA-256 hash of the fixture body. It does not store the body, signatures, or private keys. The commands above use POSIX shell syntax; development and tests have been run on Python 3.12 in Linux. Other platforms have not been validated for this prototype.

The SDK and this project are open source. No subscription, paid API, paid model, hosted service, wallet file, chain endpoint, TAO, or transaction is used by the demo. Dependency installation requires access to the package index; after installation, the demo itself runs locally without external service calls.

## What the demo checks

Each run creates three random sr25519 identities in memory and uses a reference ASGI app with the actual Bittensor SDK. It does not configure or clear Bittensor's process-global verifier registry; the reference app keeps its trusted sender mapping and replay cache per instance.

The built-in demo enables 14 checks:

- A valid signed request reaches the handler; an unsigned request is rejected.
- Authentication rejects an unsigned malformed JSON body before the app parses it.
- Changing the raw request body, query string, HTTP method, or receiver invalidates the signature or request.
- Stale and future nonces and a declared-scheme downgrade are rejected.
- A signed request from an untrusted sender fails closed. The reusable runner includes this probe only when `attacker_signer` is supplied.
- Replaying an accepted request is rejected, and a bad signature does not consume the legitimate sender's nonce.
- A percent-encoded path (`/echo%20me`) is signed and verified in wire form while the ASGI route sees its decoded form (`/echo me`).

The harness rejects malformed origin-form targets before dispatch, including absolute URIs, fragments, invalid percent escapes, unescaped spaces or non-ASCII characters, and an empty trailing query marker. It also flags an ASGI app that returns without completing its response. Negative authentication probes accept HTTP 401 or 403; the valid probe must receive a 2xx response. A timeout or application exception is recorded as a failed observation.

## Use it with your ASGI app

The reusable entry point accepts an ASGI application and a test signer. Your app should fail unknown senders closed and pass `expected_crypto_type` from a server-controlled trusted registry, along with an app-owned or shared replay store, to `bittensor.http_auth.verify`. Do not derive the trusted scheme from an incoming crypto header. The reference app in `src/btauth_lab/demo_app.py` demonstrates per-instance policy and replay state.

```python
import asyncio
import secrets
import bittensor as bt
from bittensor.keyfiles import Keypair
from btauth_lab import run_conformance_suite

sender = Keypair.create_from_seed(secrets.token_bytes(32), crypto_type=bt.CRYPTO_SR25519)
receiver = "<your test receiver SS58 address>"
attacker = Keypair.create_from_seed(secrets.token_bytes(32), crypto_type=bt.CRYPTO_SR25519)

report = asyncio.run(run_conformance_suite(
    app,
    signer=sender,
    receiver_ss58=receiver,
    target="/generate?prompt=alpha%20beta",
    body=b'{ "prompt" : "hello" }',
    encoded_path_target="/echo%20me?probe=encoded%20path",  # optional probe
    attacker_signer=attacker,  # optional: enables unknown-sender coverage
    method_probe=True,  # optional: enable only if auth runs before method routing
    parse_order_probe=True,  # optional: require auth before JSON parsing
))
assert report.passed, report.to_dict()
```

For production FastAPI wiring, follow the [official signed-request guide](https://www.bittensor.com/docs/guides/signed-requests): hash `await request.body()` before parsing and reconstruct the signed target from `scope["raw_path"]` plus `scope["query_string"]`. The demo app shows the same boundary in a small framework-free ASGI example.

## Scope and security boundaries

- The harness dispatches ASGI calls in-process and itself opens no TCP socket or Subtensor RPC/HTTP request; a custom ASGI app can still perform its own network operations.
- The demo uses generated test identities only in memory. It does not read or write wallet files or submit chain transactions.
- The report contains no request body, signer address, private key, or signature.
- The demo does **not** prove production safety, chain state, subnet permissions, multi-host nonce-store behavior, TLS configuration, or cross-language interoperability.
- ASGI applications are executable Python code. Only run a test app you trust; this is an integration harness, not a sandbox.
- The built-in example is a teaching fixture, not production middleware. A real service still needs its own authorization policy, rate limits, shared nonce store where appropriate, and operational controls.

## Project files

- `src/btauth_lab/`: reusable ASGI runner, CLI, report generation, and reference app.
- `tests/`: tests pinned to Bittensor 11.3.11.
- `docs/PROJECT_OVERVIEW.md`: short submission-ready project overview.
- `docs/DEMO_PLAN.md`: recorded demo walkthrough.
- `docs/GO_TO_MARKET.md`: concise adoption and sustainability pitch.

## Sources

- [Official 2026 Bittensor Global Hackathon](https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon)
- [Bittensor 11 migration guide](https://www.bittensor.com/docs/migration)
- [Signed requests and `btauth/1` guide](https://www.bittensor.com/docs/guides/signed-requests)
- [Official Python SDK testing guide](https://www.bittensor.com/docs/internals/sdk-tests)
- [Bittensor SDK source](https://github.com/opentensor/subtensor/tree/main/sdk/python)
- [Related Go implementation and conformance tests](https://github.com/omniaura/gamma-go)
- [Related Rust/Axum implementation](https://crates.io/crates/rtao-btauth)
