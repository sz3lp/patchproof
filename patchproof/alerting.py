"""Pro tier alerting: fleet watchlist diffing, webhook delivery, and cyber-insurance HTML/PDF reports."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Optional

import requests

from .matcher import evaluate_fleet


def diff_fleet_findings(
    previous_snapshot: dict[str, list[str]],
    current_eval: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Compare current CVE findings against previous device->CVE snapshot.

    Returns (new_alerts, updated_snapshot).
    """
    new_alerts: list[dict[str, Any]] = []
    updated_snapshot: dict[str, list[str]] = {}

    for dev in current_eval.get("devices", []):
        key = f"{dev.get('client','')}::{dev.get('hostname','')}::{dev.get('version','')}"
        prev_cves = set(previous_snapshot.get(key, []))
        cur_cves = [m["cve_id"] for m in dev.get("matches", [])]
        updated_snapshot[key] = cur_cves

        fresh = [m for m in dev.get("matches", []) if m["cve_id"] not in prev_cves]
        if fresh:
            new_alerts.append({
                "client": dev.get("client"),
                "hostname": dev.get("hostname"),
                "model": dev.get("model"),
                "version": dev.get("version"),
                "target_version": (dev.get("upgrade") or {}).get("target_version"),
                "new_matches": fresh,
            })

    return new_alerts, updated_snapshot


def format_slack_teams_payload(alerts: list[dict[str, Any]], msp_name: str = "PatchProof") -> dict[str, Any]:
    """Build a concise, human-readable webhook payload for Slack/Teams/Discord."""
    lines = [f"*{msp_name} Daily Firewall Advisory Alert* ({len(alerts)} device(s) newly affected)"]
    for a in alerts:
        kev_tags = [m["cve_id"] + (" [CISA KEV]" if m["is_kev"] else "") for m in a["new_matches"][:5]]
        tgt = a.get("target_version") or "Check Upgrade Path"
        lines.append(
            f"- *{a['client']} / {a['hostname']}* ({a['model']} `{a['version']}`) -> Patch to `{tgt}`: "
            + ", ".join(kev_tags)
        )
    text = "\n".join(lines)
    return {"text": text, "content": text}


def send_webhook_alert(webhook_url: str, alerts: list[dict[str, Any]], msp_name: str = "PatchProof") -> int:
    """Deliver alert payload to Slack/Teams/Discord/PSA webhook; returns HTTP status code."""
    if not alerts:
        return 204
    payload = format_slack_teams_payload(alerts, msp_name=msp_name)
    resp = requests.post(webhook_url, json=payload, timeout=15)
    resp.raise_for_status()
    return resp.status_code


def render_insurance_report_html(
    eval_result: dict[str, Any],
    msp_name: str = "PatchProof Audit",
    client_filter: Optional[str] = None,
) -> str:
    """Render a clean, printable white-label Cyber Insurance Firmware Compliance report."""
    devices = eval_result.get("devices", [])
    if client_filter:
        devices = [d for d in devices if d.get("client", "").lower() == client_filter.lower()]

    total = len(devices)
    kev_hits = sum(d["kev_count"] for d in devices)
    passing = sum(1 for d in devices if d["risk_tier"] == "PASS")
    crit = sum(1 for d in devices if d["risk_tier"] == "CRITICAL")

    rows_html = []
    for d in devices:
        cves = d.get("matches", [])
        cve_links = ", ".join(
            f'<a href="{html.escape(m["advisory_url"] or m["nvd_url"])}">{html.escape(m["cve_id"])}</a>'
            + (" (KEV)" if m["is_kev"] else "")
            for m in cves[:6]
        ) or "None"
        tgt = (d.get("upgrade") or {}).get("target_version") or "Up to date"
        rows_html.append(
            f"<tr>"
            f"<td>{html.escape(d.get('client',''))}</td>"
            f"<td>{html.escape(d.get('hostname',''))}<br><small>{html.escape(d.get('model',''))}</small></td>"
            f"<td><code>{html.escape(d.get('version',''))}</code></td>"
            f"<td><span class='badge badge-{d['risk_tier'].lower()}'>{html.escape(d['risk_tier'])}</span></td>"
            f"<td>{d['kev_count']}</td>"
            f"<td>{cve_links}</td>"
            f"<td><code>{html.escape(str(tgt))}</code></td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{html.escape(msp_name)} - Cyber Insurance Firmware Compliance Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #0f172a; margin: 32px; }}
  h1 {{ font-size: 20px; margin-bottom: 4px; }}
  .meta {{ color: #475569; font-size: 12px; margin-bottom: 20px; }}
  .kpis {{ display: flex; gap: 16px; margin-bottom: 20px; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 14px; min-width: 120px; }}
  .kpi strong {{ display: block; font-size: 20px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f8fafc; font-weight: 600; }}
  .badge {{ padding: 2px 6px; border-radius: 4px; font-weight: 600; font-size: 11px; }}
  .badge-critical {{ background: #fee2e2; color: #991b1b; }}
  .badge-high {{ background: #ffedd5; color: #9a3412; }}
  .badge-medium {{ background: #fef9c3; color: #854d0e; }}
  .badge-pass {{ background: #dcfce7; color: #166534; }}
</style>
</head>
<body>
  <h1>{html.escape(msp_name)} — Edge Firewall Firmware &amp; KEV Audit</h1>
  <div class="meta">
    Generated: {html.escape(eval_result.get('evaluated_at',''))} |
    Advisory Catalog Snapshot: {html.escape(eval_result.get('advisory_bundle_generated_at',''))}
  </div>
  <div class="kpis">
    <div class="kpi"><span>Devices Audited</span><strong>{total}</strong></div>
    <div class="kpi"><span>Passing</span><strong>{passing}</strong></div>
    <div class="kpi"><span>Critical</span><strong>{crit}</strong></div>
    <div class="kpi"><span>CISA KEV Matches</span><strong>{kev_hits}</strong></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Client</th><th>Device</th><th>Firmware</th><th>Status</th><th>KEVs</th><th>Matched Advisories</th><th>Target Safe Version</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>
</body>
</html>"""


def run_watchlist_check(
    watchlist_path: Path,
    bundle_path: Path,
    state_path: Path,
    webhook_url: Optional[str] = None,
    msp_name: str = "PatchProof",
) -> dict[str, Any]:
    """Run scheduled Pro watchlist check against latest advisories.json and emit diffs."""
    assets = json.loads(watchlist_path.read_text(encoding="utf-8"))
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    prev_state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}

    eval_result = evaluate_fleet(assets, bundle)
    alerts, new_state = diff_fleet_findings(prev_state, eval_result)

    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(new_state, indent=2), encoding="utf-8")

    webhook_status = None
    if webhook_url and alerts:
        webhook_status = send_webhook_alert(webhook_url, alerts, msp_name=msp_name)

    return {
        "evaluated_devices": eval_result["summary"]["total_devices"],
        "new_alert_devices": len(alerts),
        "alerts": alerts,
        "webhook_status": webhook_status,
    }
