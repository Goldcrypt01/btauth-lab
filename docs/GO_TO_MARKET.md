# Go-to-Market — BTAUTH Lab

## Who needs it

The initial users are Bittensor subnet teams migrating services to SDK v11: miner authors who expose HTTP endpoints, validator authors who sign requests, and maintainers responsible for integration tests and releases. They need quick feedback before wiring a service to a live subnet or publishing an endpoint.

## Adoption wedge

Keep the product as a free, local CLI and Python test helper. Make the first try one command (`btauth-lab demo`) and make the report easy to attach to pull requests. Publish the source on GitHub with an exact SDK pin, documented setup, and a one-minute walkthrough. Then invite a small number of subnet teams to add one probe to their existing CI; their first feedback should reveal missing endpoints, auth policy assumptions, and framework compatibility needs.

The first deliverable intentionally has no dashboard, hosted service, paywall, model dependency, or infrastructure bill. The same CI artifact can run on a developer laptop or an existing free/community CI plan chosen by the project maintainer.

## Differentiation

BTAUTH Lab does not compete with `btcli`, Subtensor localnet, or the SDK's unit test suite. Those tools handle chain operations, local chain behavior, or direct SDK primitives. BTAUTH Lab focuses on the application-side ASGI boundary: encoded request targets, raw body bytes, HTTP rejection mapping, and replay behavior in the user's handler. Related Go and Rust implementations exist; this project is a narrow Python SDK-v11 integration tool, not a new signer or protocol fork.

## Sustainability

The core remains open source and free to run. Growth can come from becoming a reusable test step in subnet templates and CI, plus community contributions for additional ASGI adapters and cross-language test vectors. If maintainers later want paid support, sponsorship, or hosted multi-implementation testing, that is an optional future decision; none is required to build, run, or demo the hackathon prototype.

## Next steps

1. Publish only after Golden reviews the exact repository contents and account destination.
2. Ask subnet maintainers to test the runner against one real, local HTTP handler and report false positives.
3. Add a documented CI example and additional adversarial cases requested by adopters.
4. Consider optional cross-language differential runs only when there is a clear maintainer need and a free local test path.
