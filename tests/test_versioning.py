"""Unit tests for deterministic firmware versioning and CSAF/NVD range matching."""

from patchproof.versioning import (
    choose_safe_target_for_branch,
    parse_fortinet_csaf_expr,
    parse_version,
    version_matches_range,
)


def test_parse_fortios_and_builds():
    v1 = parse_version("FortiOS v7.2.4,build1396")
    v2 = parse_version("7.2.10")
    v3 = parse_version("7.4.0")
    assert v1 is not None and v2 is not None and v3 is not None
    assert v1.canonical == "7.2.4"
    assert v1.branch_str == "7.2"
    assert v1 < v2 < v3


def test_parse_cisco_asa_and_ios_xe():
    asa_old = parse_version("9.16(4)")
    asa_patch = parse_version("9.16(4)50")
    asa_fix = parse_version("9.16.4.104")
    assert asa_old < asa_patch < asa_fix

    xe_a = parse_version("17.9.4")
    xe_b = parse_version("17.9.4a")
    xe_c = parse_version("17.9.5")
    assert xe_a < xe_b < xe_c


def test_fortinet_csaf_range_parsing_and_boundaries():
    rng = parse_fortinet_csaf_expr("FortiOS >=7.6.0|<=7.6.4")
    assert rng is not None
    assert version_matches_range("7.6.0", rng) is True
    assert version_matches_range("7.6.4", rng) is True
    assert version_matches_range("7.6.5", rng) is False
    assert version_matches_range("7.4.9", rng) is False

    all_72 = parse_fortinet_csaf_expr("FortiOS 7.2 all versions")
    assert all_72 is not None
    assert version_matches_range("7.2.1", all_72) is True
    assert version_matches_range("7.2.11", all_72) is True
    assert version_matches_range("7.4.0", all_72) is False


def test_nvd_bounded_range_prevents_cross_branch_false_positive():
    rng = {"product": "cisco_asa", "branch": "9.16", "max_excl": "9.16.4.104"}
    assert version_matches_range("9.16(4)", rng) is True
    assert version_matches_range("9.16.4.104", rng) is False
    # Different branch (9.18) must NOT match a 9.16-scoped upper bound
    assert version_matches_range("9.18.4.90", rng) is False


def test_choose_safe_target_for_branch():
    ranges = [
        {"product": "fortios", "branch": "7.2", "min_incl": "7.2.0", "max_incl": "7.2.7"},
        {"product": "fortios", "branch": "7.2", "min_incl": "7.2.0", "max_excl": "7.2.10"},
    ]
    fixed = [
        {"product": "fortios", "branch": "7.2", "version": "7.2.8"},
        {"product": "fortios", "branch": "7.2", "version": "7.2.10"},
    ]
    # 7.2.8 is still caught by second range (< 7.2.10), so target must skip to 7.2.10
    assert choose_safe_target_for_branch("7.2.4", ranges, fixed) == "7.2.10"
    assert choose_safe_target_for_branch("7.2.10", ranges, fixed) is None
