from __future__ import annotations

import argparse
import asyncio
import secrets
from pathlib import Path

import bittensor as bt
from bittensor.keyfiles import Keypair

from .harness import run_conformance_suite
from .report import write_html, write_json


def _temporary_keypair() -> Keypair:
    """Create a random, in-memory sr25519 identity; never writes a wallet file."""
    return Keypair.create_from_seed(secrets.token_bytes(32), crypto_type=bt.CRYPTO_SR25519)


async def _run_demo(timeout_seconds: float):
    from .demo_app import make_demo_app

    sender = _temporary_keypair()
    receiver = _temporary_keypair()
    attacker = _temporary_keypair()
    app = make_demo_app(
        receiver.ss58_address,
        trusted_senders={sender.ss58_address: sender.crypto_type},
    )
    return await run_conformance_suite(
        app,
        signer=sender,
        receiver_ss58=receiver.ss58_address,
        attacker_signer=attacker,
        encoded_path_target="/echo%20me?probe=encoded%20path",
        method_probe=True,
        parse_order_probe=True,
        timeout_seconds=timeout_seconds,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="btauth-lab",
        description="Run local Bittensor btauth/1 integration and adversarial checks.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    demo = subparsers.add_parser("demo", help="run the built-in in-process ASGI demo")
    demo.add_argument(
        "--out-dir",
        type=Path,
        default=Path("build/btauth-lab"),
        help="directory for report.json and report.html (default: build/btauth-lab)",
    )
    demo.add_argument("--timeout", type=float, default=2.0, help="per-request timeout in seconds")
    demo.add_argument("--quiet", action="store_true", help="print only the final result")
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    report = asyncio.run(_run_demo(args.timeout))
    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = write_json(report, args.out_dir / "report.json")
    html_path = write_html(report, args.out_dir / "report.html")
    summary = report.summary
    result = "PASS" if report.passed else "FAIL"
    print(f"BTAUTH Lab {result}: {summary['passed']}/{summary['total']} checks passed")
    if not args.quiet:
        for case in report.cases:
            mark = "PASS" if case.passed else "FAIL"
            statuses = ",".join("ERR" if s is None else str(s) for s in case.observed_statuses)
            print(f"  {mark:4} {case.case_id:48} {statuses}")
    print(f"JSON: {json_path}")
    print(f"HTML: {html_path}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
