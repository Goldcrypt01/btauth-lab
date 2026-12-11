from __future__ import annotations

import html
import json
from pathlib import Path

from .harness import AuditReport


def write_json(report: AuditReport, path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return destination


def render_html(report: AuditReport) -> str:
    data = report.to_dict()
    summary = report.summary
    overall = "PASS" if report.passed else "FAIL"
    badge_class = "pass" if report.passed else "fail"
    rows: list[str] = []
    for case in report.cases:
        result = "PASS" if case.passed else "FAIL"
        statuses = ", ".join(
            "timeout/error" if status is None else str(status) for status in case.observed_statuses
        )
        latencies = ", ".join(f"{value:.3f} ms" for value in case.latency_ms)
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(case.case_id)}</code></td>"
            f"<td>{html.escape(case.description)}</td>"
            f"<td>{html.escape(case.expected)}</td>"
            f"<td>{html.escape(statuses)}</td>"
            f"<td>{html.escape(latencies)}</td>"
            f'<td><span class="{"pass" if case.passed else "fail"}">{result}</span></td>'
            f"<td>{html.escape(case.note)}</td>"
            "</tr>"
        )
    embedded = html.escape(json.dumps(data, indent=2, sort_keys=True))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BTAUTH Lab report</title>
<style>
:root {{ color-scheme: light dark; font-family: ui-sans-serif, system-ui, sans-serif; }}
body {{ max-width: 1180px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }}
h1 {{ margin-bottom: .25rem; }}
.meta {{ color: #667085; }}
.summary {{ display: flex; gap: .75rem; flex-wrap: wrap; margin: 1.2rem 0; }}
.card {{ border: 1px solid #8885; border-radius: .65rem; padding: .75rem 1rem; min-width: 7rem; }}
.badge, .pass, .fail {{ font-weight: 700; }} .pass {{ color: #15803d; }} .fail {{ color: #dc2626; }}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; min-width: 860px; }}
th, td {{ text-align: left; vertical-align: top; border-bottom: 1px solid #8885; padding: .65rem; }}
pre {{ overflow: auto; background: #8881; padding: 1rem; border-radius: .5rem; }}
</style>
</head>
<body>
<h1>BTAUTH Lab — local integration report</h1>
<p><span class="badge {badge_class}">{overall}</span> · {summary["passed"]}/{summary["total"]} checks passed</p>
<p class="meta">Bittensor SDK {html.escape(report.bittensor_version)} · {html.escape(report.generated_at_utc)} · {html.escape(report.transport)}</p>
<div class="summary">
<div class="card"><strong>Passed</strong><br>{summary["passed"]}</div>
<div class="card"><strong>Failed</strong><br>{summary["failed"]}</div>
<div class="card"><strong>Body SHA-256</strong><br><code>{html.escape(report.request_sha256[:16])}…</code></div>
</div>
<p>This run is local-only. It does not verify chain behavior, production deployment, or multi-host replay storage.</p>
<div class="table-wrap"><table>
<thead><tr><th>Check</th><th>Probe</th><th>Expected</th><th>Observed status</th><th>Latency</th><th>Result</th><th>Notes</th></tr></thead>
<tbody>{"".join(rows)}</tbody>
</table></div>
<details><summary>Machine-readable report</summary><pre>{embedded}</pre></details>
</body>
</html>
"""


def write_html(report: AuditReport, path: str | Path) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(render_html(report), encoding="utf-8")
    return destination
