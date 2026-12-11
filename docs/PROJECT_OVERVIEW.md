# Project Overview — BTAUTH Lab

**Track:** Track 2 — Bittensor Developer Tools & Infrastructure

**One-line description:** BTAUTH Lab is a $0, local-only conformance runner that checks whether a Bittensor v11 ASGI miner endpoint handles signed HTTP requests safely across real application request boundaries.

## The problem

Bittensor 11 removed the built-in Axon/Dendrite/Synapse networking stack, as detailed in the [official migration guide](https://www.bittensor.com/docs/migration). Subnet teams now assemble their own HTTP clients, servers, and request schemas around `bittensor.http_auth`. The SDK provides the signing and verification primitives, but a project still has to preserve the original request bytes and percent-encoded target through its chosen web framework. Small integration mistakes can make valid peers fail or weaken an authentication boundary.

## What is built

BTAUTH Lab uses the official Bittensor SDK 11.3.11 to sign requests and probes an ASGI app in-process. Its 14-check built-in demo covers valid and unsigned requests, authentication-before-JSON-parse ordering, body/query/method tampering, receiver binding, stale/future nonces, trusted-scheme substitution, unknown senders, replay, invalid-signature replay-store poisoning, and percent-encoded paths. The harness also validates request-target syntax and flags incomplete ASGI responses. It produces JSON and self-contained HTML reports with statuses, latency, and a body hash.

The test identities are random and in-memory, and the reference app keeps its trust mapping and replay cache per instance. The default run uses no wallet files, chain connection, TAO, paid APIs, model credits, hosting, or transaction submission.

## Why it fits Bittensor

The tool targets a Bittensor-specific interface (`bittensor.http_auth` and the `btauth/1` wire format) while staying compatible with developers' own ASGI framework and app logic. It complements the SDK's [direct sign/verify tests](https://www.bittensor.com/docs/internals/sdk-tests) by testing the application's framework adapter, raw-body handling, and encoded path reconstruction. It is not a chain emulator or a claim of live-network integration.

## Prototype status

- SDK pinned and locally installed: `bittensor==11.3.11`.
- Prototype includes reusable runner, demo ASGI app, CLI, JSON/HTML report generation, and tests.
- The public repository is available at https://github.com/Goldcrypt01/btauth-lab; BTAUTH Lab was submitted to the 2026 Bittensor Global Hackathon in the Developer Tools & Infrastructure track.

## Short pitch

“Bittensor v11 gives subnet teams the signing primitives, but each team now owns the HTTP boundary. BTAUTH Lab runs realistic, adversarial `btauth/1` requests through an ASGI app locally, catches raw-body, encoded-path, receiver, freshness, scheme, and replay mistakes, and produces evidence the team can reproduce in CI—all without a chain endpoint, TAO, or paid service.”
