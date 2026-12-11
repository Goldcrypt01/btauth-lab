# Demo Plan — BTAUTH Lab

**Target length:** 60–75 seconds

**Setup:** a clean clone, Python 3.10–3.14, and `uv`. Install the pinned SDK and test tools with `uv sync --locked --extra test`; no chain credentials or wallet files are needed. Before recording, run `uv run btauth-lab demo --out-dir build/btauth-lab` and `uv run pytest`.

## Walkthrough

1. **0–10 sec — Explain the gap.** Show the README line explaining that v11 provides `http_auth.sign` / `verify`, while subnet developers supply their own HTTP layer.
2. **10–22 sec — Show the command.** Run `uv run btauth-lab demo`. Point out that the harness creates disposable test identities in memory and calls the real SDK; no wallet file or chain endpoint is configured.
3. **22–43 sec — Show the adversarial checks.** The built-in run reports 14/14 checks: valid and unsigned requests, authentication before JSON parsing, raw-body/query/method tampering, receiver mismatch, stale/future nonce, scheme mismatch, untrusted sender, replay, and invalid-signature replay behavior.
4. **43–57 sec — Highlight the framework edge.** Explain that the signed target is `/echo%20me?...` while ASGI routes against `/echo me`; BTAUTH Lab checks that the wire-encoded path is what verification sees. Mention that malformed request targets and incomplete ASGI responses also have focused regression tests.
5. **57–70 sec — Open the report.** Show `build/btauth-lab/report.html` and the JSON artifact, noting that the report records response codes, timings, and a request hash—not payloads or private keys.
6. **Close — State the boundary.** “This proves the local application adapter behavior tested here; it does not claim chain deployment or production certification.”

## Final pre-record check

- Run `uv sync --locked --extra test`, `uv run pytest`, and `uv run btauth-lab demo` from a clean checkout.
- Verify the console reports every built-in scenario passing (14/14).
- Verify the report says `in-process ASGI call; no TCP socket` and `local_only: true`.
- Keep API keys, wallet files, external dashboards, and live chain pages out of the recording.
