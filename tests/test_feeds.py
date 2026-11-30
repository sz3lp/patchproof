"""Tests for CSAF and NVD feed parsing logic using realistic official payload shapes."""

from patchproof.feeds import compact_advisory_record, parse_fortinet_csaf, parse_nvd_cve_item
from patchproof.versioning import version_matches_range


def test_parse_fortinet_csaf_extracts_exact_ranges_and_fixes():
    sample_csaf = {
        "document": {
            "title": "Path traversal in CLI",
            "tracking": {"id": "FG-IR-26-122", "current_release_date": "2026-09-10T00:00:00Z"},
            "references": [{"url": "https://fortiguard.fortinet.com/psirt/FG-IR-26-122"}],
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2025-61624",
                "title": "FortiOS - MEDIUM - FG-IR-26-122",
                "notes": [{"category": "summary", "text": "Arbitrary file write in FortiOS CLI."}],
                "scores": [{"cvss_v3": {"baseScore": 5.4, "baseSeverity": "MEDIUM", "vectorString": "CVSS:3.1/..."}}],
                "product_status": {
                    "known_affected": [
                        "FortiOS >=7.6.0|<=7.6.4",
                        "FortiOS >=7.4.0|<=7.4.9",
                        "FortiOS 7.2 all versions",
                    ],
                    "known_not_affected": [
                        "FortiOS-7.6.5",
                        "FortiOS-7.4.10",
                    ],
                },
            }
        ],
    }

    items = parse_fortinet_csaf(sample_csaf)
    assert len(items) == 1
    rec = items[0]
    assert rec["cve_id"] == "CVE-2025-61624"
    assert rec["advisory_id"] == "FG-IR-26-122"
    assert rec["cvss_score"] == 5.4
    assert any(version_matches_range("7.4.9", r) for r in rec["affected_ranges"])
    assert not any(version_matches_range("7.4.10", r) for r in rec["affected_ranges"])
    assert any(f["version"] == "7.6.5" for f in rec["fixed_versions"])


def test_parse_nvd_cve_clamps_unbounded_start_version():
    nvd_cve = {
        "id": "CVE-2026-76418",
        "published": "2026-10-01T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "Denial of service in Cisco Secure Firewall ASA."}],
        "metrics": {
            "cvssMetricV31": [{"cvssData": {"baseScore": 8.6, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/..."}}]
        },
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "9.18",
                                "versionEndExcluding": "9.18.4.96",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:cisco:secure_firewall_threat_defense:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "7.6.0",
                            },
                        ]
                    }
                ]
            }
        ],
    }

    asa = parse_nvd_cve_item(nvd_cve, "cisco", "cisco_asa")
    assert asa is not None
    assert version_matches_range("9.18.4.50", asa["affected_ranges"][0]) is True
    assert version_matches_range("9.18.4.96", asa["affected_ranges"][0]) is False

    ftd = parse_nvd_cve_item(nvd_cve, "cisco", "cisco_ftd")
    assert ftd is not None
    # Unbounded start 7.6.0 clamped so 7.7.15 doesn't false-positive
    assert version_matches_range("7.6.0", ftd["affected_ranges"][0]) is True
    assert version_matches_range("7.7.15", ftd["affected_ranges"][0]) is False


def test_compact_advisory_record_merges_exact_versions_and_preserves_matching():
    rec = {
        "cve_id": "CVE-2026-20012",
        "affected_ranges": [
            {"product": "cisco_asa", "branch": "9.16", "exact_versions": ["9.16.1"], "raw_expr": "cpe:long1"},
            {"product": "cisco_asa", "branch": "9.16", "exact_versions": ["9.16.2"], "raw_expr": "cpe:long2"},
            {"product": "cisco_asa", "branch": "9.16", "exact_versions": ["9.16.2"], "raw_expr": "cpe:dup"},
            {"product": "cisco_asa", "branch": "9.18", "max_excl": "9.18.4.96", "raw_expr": "cpe:bound"},
            {"product": "cisco_asa", "branch": "9.18", "max_excl": "9.18.4.96", "raw_expr": "cpe:bound_dup"},
        ],
        "fixed_versions": [
            {"product": "cisco_asa", "branch": "9.18", "version": "9.18.4.96"},
            {"product": "cisco_asa", "branch": "9.18", "version": "9.18.4.96"},
        ],
    }
    compacted = compact_advisory_record(rec)
    assert len(compacted["affected_ranges"]) == 2
    assert len(compacted["fixed_versions"]) == 1
    assert all("raw_expr" not in r for r in compacted["affected_ranges"])
    assert any(version_matches_range("9.16(2)", r) for r in compacted["affected_ranges"])
    assert any(version_matches_range("9.18.4.50", r) for r in compacted["affected_ranges"])
    assert not any(version_matches_range("9.18.4.96", r) for r in compacted["affected_ranges"])
