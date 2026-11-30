"""Tests for Pro alerting diffs, FastAPI monitoring endpoints, and insurance HTML report."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from patchproof.alerting import diff_fleet_findings, format_slack_teams_payload, render_insurance_report_html, run_watchlist_check
from patchproof.pro_server import create_app


BUNDLE = {
    "generated_at": "2026-11-30T12:00:00Z",
    "advisories": [
        {
            "cve_id": "CVE-2026-76418",
            "vendor": "cisco",
            "products": ["cisco_asa"],
            "title": "Cisco ASA Tunnel DoS",
            "summary": "Tunnel DoS in ASA.",
            "severity": "HIGH",
            "cvss_score": 8.6,
            "is_kev": True,
            "kev_due_date": "2026-12-01",
            "kev_ransomware": "Unknown",
            "advisory_id": "cisco-sa-asaftd-tunnel-dos-s6mgkb75",
            "advisory_url": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-tunnel-dos-s6mgkb75",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-76418",
            "exposure_surfaces": [],
            "affected_ranges": [
                {"product": "cisco_asa", "branch": "9.16", "max_excl": "9.16.4.104"}
            ],
            "fixed_versions": [
                {"product": "cisco_asa", "branch": "9.16", "version": "9.16.4.104"}
            ],
        }
    ],
}


def test_watchlist_diff_and_slack_payload(tmp_path: Path):
    bundle_path = tmp_path / "advisories.json"
    watchlist_path = tmp_path / "watchlist.json"
    state_path = tmp_path / "state.json"

    bundle_path.write_text(json.dumps(BUNDLE), encoding="utf-8")
    watchlist_path.write_text(
        json.dumps([
            {
                "client": "Redwood CPA",
                "hostname": "ASA-RW-01",
                "vendor": "cisco",
                "product": "cisco_asa",
                "model": "ASA 5516-X",
                "version": "9.16(4)",
            }
        ]),
        encoding="utf-8",
    )

    first = run_watchlist_check(watchlist_path, bundle_path, state_path)
    assert first["new_alert_devices"] == 1
    payload = format_slack_teams_payload(first["alerts"], msp_name="Apex MSP")
    assert "CVE-2026-76418 [CISA KEV]" in payload["text"]
    assert "9.16.4.104" in payload["text"]

    # Second run without bundle change produces 0 new alerts
    second = run_watchlist_check(watchlist_path, bundle_path, state_path)
    assert second["new_alert_devices"] == 0


def test_pro_fastapi_endpoints(tmp_path: Path):
    bundle_path = tmp_path / "advisories.json"
    bundle_path.write_text(json.dumps(BUNDLE), encoding="utf-8")
    app = create_app(bundle_path=bundle_path, data_dir=tmp_path / "pro")
    client = TestClient(app)

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["bundle_ready"] is True

    r_post = client.post(
        "/api/pro/watchlists",
        json={
            "msp_id": "apex-msp",
            "msp_name": "Apex Managed IT",
            "assets": [
                {
                    "client": "Redwood CPA",
                    "hostname": "ASA-RW-01",
                    "vendor": "cisco",
                    "product": "cisco_asa",
                    "model": "ASA 5516-X",
                    "version": "9.16(4)",
                }
            ],
        },
    )
    assert r_post.status_code == 200
    assert r_post.json()["summary"]["total_kev_hits"] == 1

    r_chk = client.post("/api/pro/watchlists/apex-msp/check")
    assert r_chk.status_code == 200
    assert r_chk.json()["new_alert_devices"] == 0

    r_rep = client.get("/api/pro/watchlists/apex-msp/report")
    assert r_rep.status_code == 200
    assert "Apex Managed IT" in r_rep.text
    assert "CVE-2026-76418" in r_rep.text
