"""Tests for fleet CVE matching, exposure triage, and upgrade-path guidance."""

from patchproof.matcher import evaluate_fleet


SAMPLE_BUNDLE = {
    "generated_at": "2026-11-30T12:00:00Z",
    "advisories": [
        {
            "cve_id": "CVE-2024-21762",
            "vendor": "fortinet",
            "products": ["fortios"],
            "title": "FortiOS SSL-VPN Out-of-Bound Write",
            "summary": "Out-of-bound write in FortiOS SSL-VPN allows unauthenticated RCE.",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "is_kev": True,
            "kev_due_date": "2024-02-16",
            "kev_ransomware": "Known",
            "advisory_id": "FG-IR-24-015",
            "advisory_url": "https://fortiguard.fortinet.com/psirt/FG-IR-24-015",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-21762",
            "exposure_surfaces": ["ssl-vpn"],
            "affected_ranges": [
                {"product": "fortios", "branch": "7.2", "min_incl": "7.2.0", "max_incl": "7.2.6"},
                {"product": "fortios", "branch": "7.4", "min_incl": "7.4.0", "max_incl": "7.4.2"},
            ],
            "fixed_versions": [
                {"product": "fortios", "branch": "7.2", "version": "7.2.7"},
                {"product": "fortios", "branch": "7.4", "version": "7.4.3"},
            ],
        },
        {
            "cve_id": "CVE-2025-61624",
            "vendor": "fortinet",
            "products": ["fortios"],
            "title": "FortiOS CLI Path Traversal",
            "summary": "Path traversal in FortiOS CLI.",
            "severity": "MEDIUM",
            "cvss_score": 5.4,
            "is_kev": True,
            "kev_due_date": "2026-10-19",
            "kev_ransomware": "Unknown",
            "advisory_id": "FG-IR-26-122",
            "advisory_url": "https://fortiguard.fortinet.com/psirt/FG-IR-26-122",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2025-61624",
            "exposure_surfaces": ["cli-admin"],
            "affected_ranges": [
                {"product": "fortios", "branch": "7.2", "all_on_branch": True},
                {"product": "fortios", "branch": "7.4", "min_incl": "7.4.0", "max_incl": "7.4.9"},
            ],
            "fixed_versions": [
                {"product": "fortios", "branch": "7.4", "version": "7.4.10"},
            ],
        },
    ],
}


def test_evaluate_fleet_identifies_kev_exposure_and_train_upgrade():
    assets = [
        {
            "client": "Northstar",
            "hostname": "FW-NS-60F",
            "vendor": "fortinet",
            "product": "fortios",
            "model": "FortiGate-60F",
            "version": "7.2.4",
            "ssl_vpn_enabled": True,
            "wan_admin_exposed": False,
        },
        {
            "client": "Summit",
            "hostname": "FW-SUM-80F",
            "vendor": "fortinet",
            "product": "fortios",
            "model": "FortiGate-80F",
            "version": "7.4.10",
            "ssl_vpn_enabled": False,
            "wan_admin_exposed": False,
        },
    ]
    res = evaluate_fleet(assets, SAMPLE_BUNDLE)
    assert res["summary"]["total_devices"] == 2
    assert res["summary"]["critical_devices"] == 1
    assert res["summary"]["passing_devices"] == 1

    fw_ns = res["devices"][0]
    assert fw_ns["hostname"] == "FW-NS-60F"
    assert fw_ns["risk_tier"] == "CRITICAL"
    assert fw_ns["kev_count"] == 2
    assert fw_ns["exposed_count"] == 1  # CVE-2024-21762 exposed via SSL-VPN
    # Since 7.2 has all_on_branch affected in CVE-2025-61624, upgrade points across train to 7.4.10
    assert fw_ns["upgrade"]["requires_train_upgrade"] is True
    assert fw_ns["upgrade"]["target_version"] == "7.4.10"
    assert fw_ns["upgrade"]["needs_official_path_check"] is True


def test_mitigated_ssl_vpn_reduces_exposure_status():
    assets = [
        {
            "client": "Harbor",
            "hostname": "FW-HARBOR",
            "vendor": "fortinet",
            "product": "fortios",
            "model": "FortiGate-60F",
            "version": "7.4.1",
            "ssl_vpn_enabled": False,
            "wan_admin_exposed": False,
        }
    ]
    res = evaluate_fleet(assets, SAMPLE_BUNDLE)
    dev = res["devices"][0]
    ssl_match = [m for m in dev["matches"] if m["cve_id"] == "CVE-2024-21762"][0]
    assert ssl_match["exposure_status"] == "MITIGATED_BY_CONFIG"
    assert dev["upgrade"]["requires_train_upgrade"] is False
    assert dev["upgrade"]["target_version"] == "7.4.10"
