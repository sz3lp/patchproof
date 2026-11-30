"""Deterministic firmware target and upgrade-path guidance for Fortinet & Cisco."""

from __future__ import annotations

from urllib.parse import urlencode
from typing import Iterable, Optional

from .versioning import choose_safe_target_for_branch, parse_version

# Fortinet official supported minor train progression (6.4 -> 7.0 -> 7.2 -> 7.4 -> 7.6)
FORTIOS_TRAIN_ORDER = ["6.4", "7.0", "7.2", "7.4", "7.6"]
FORTINET_UPGRADE_TOOL_URL = "https://docs.fortinet.com/upgrade-tool/fortigate"


def _latest_safe_on_branch(
    branch: str,
    affected_ranges: Iterable[dict],
    fixed_versions: Iterable[dict],
) -> Optional[str]:
    synthetic_start = f"{branch}.0"
    # Use 0-anchor slightly below branch start so .0 is considered if ever needed
    candidates = []
    for fv in fixed_versions:
        vstr = fv.get("version") if isinstance(fv, dict) else str(fv)
        pv = parse_version(vstr)
        if pv is not None and pv.branch_str == branch:
            candidates.append(pv)
    for rng in affected_ranges:
        if rng.get("branch") == branch and rng.get("max_excl"):
            pv = parse_version(rng["max_excl"])
            if pv is not None and pv.branch_str == branch:
                candidates.append(pv)
    if not candidates:
        return None
    # Pick highest known safe version on branch
    from .versioning import version_matches_range

    rng_list = list(affected_ranges)
    safe = [
        c for c in candidates if not any(version_matches_range(c.canonical, r) for r in rng_list)
    ]
    if safe:
        safe.sort(key=lambda x: x._padded_key(5))
        return safe[-1].canonical
    candidates.sort(key=lambda x: x._padded_key(5))
    return candidates[-1].canonical


def compute_upgrade_guidance(
    vendor: str,
    product: str,
    model: str,
    current_version: str,
    matched_advisories: list[dict],
    all_product_advisories: list[dict],
) -> dict:
    """Compute same-branch patch target and safe upgrade-path notes."""
    cur = parse_version(current_version)
    if cur is None:
        return {
            "target_version": None,
            "same_branch_target": None,
            "requires_train_upgrade": False,
            "train_steps": [],
            "needs_official_path_check": False,
            "upgrade_tool_url": FORTINET_UPGRADE_TOOL_URL if vendor == "fortinet" else None,
            "note": "Unable to parse current firmware version.",
        }

    # Aggregate affected_ranges and fixed_versions for this product across all advisories
    all_ranges: list[dict] = []
    all_fixed: list[dict] = []
    for adv in all_product_advisories:
        for r in adv.get("affected_ranges", []):
            if not r.get("product") or r["product"] == product:
                all_ranges.append(r)
        for f in adv.get("fixed_versions", []):
            if not f.get("product") or f["product"] == product:
                all_fixed.append(f)

    same_branch_target = choose_safe_target_for_branch(current_version, all_ranges, all_fixed)

    # Check if any matched advisory marks the entire current branch vulnerable (e.g., 7.0 all versions)
    branch_fully_affected = False
    for adv in matched_advisories:
        for r in adv.get("affected_ranges", []):
            if (not r.get("product") or r["product"] == product) and r.get("branch") == cur.branch_str:
                if r.get("all_on_branch"):
                    branch_fully_affected = True

    if vendor == "fortinet":
        train_steps: list[str] = [cur.canonical]
        requires_train_upgrade = False
        target_version = same_branch_target

        if branch_fully_affected or not same_branch_target:
            requires_train_upgrade = True
            if cur.branch_str in FORTIOS_TRAIN_ORDER:
                idx = FORTIOS_TRAIN_ORDER.index(cur.branch_str)
                for next_branch in FORTIOS_TRAIN_ORDER[idx + 1 :]:
                    next_safe = _latest_safe_on_branch(next_branch, all_ranges, all_fixed)
                    train_steps.append(next_safe or f"{next_branch}.x (latest)")
                    if next_safe:
                        target_version = next_safe
                        break
            else:
                train_steps.append("7.4.x / 7.6.x (verify supported release)")
        else:
            train_steps.append(same_branch_target)

        # FortiOS requires verifying intermediate hops when jumping across trains or multiple patches
        needs_path_check = requires_train_upgrade
        if same_branch_target and not requires_train_upgrade:
            tgt = parse_version(same_branch_target)
            if tgt and len(tgt.segments) >= 3 and len(cur.segments) >= 3:
                if tgt.segments[2][0] - cur.segments[2][0] > 2:
                    needs_path_check = True

        note_parts = []
        if requires_train_upgrade:
            note_parts.append(
                f"Branch {cur.branch_str} has advisories with no fix on-branch (or EOL). "
                "Upgrade across minor trains sequentially."
            )
        elif same_branch_target:
            note_parts.append(
                f"Patch on branch {cur.branch_str} to {same_branch_target}."
            )
        else:
            note_parts.append("No known vulnerability matches on current branch.")

        if needs_path_check:
            note_parts.append(
                "Verify model-specific intermediate hops in Fortinet's official Upgrade Path Tool before flashing."
            )

        return {
            "target_version": target_version,
            "same_branch_target": None if requires_train_upgrade else same_branch_target,
            "requires_train_upgrade": requires_train_upgrade,
            "train_steps": train_steps,
            "needs_official_path_check": needs_path_check,
            "upgrade_tool_url": FORTINET_UPGRADE_TOOL_URL,
            "note": " ".join(note_parts),
        }

    # Cisco (ASA / FTD / IOS-XE / IOS)
    train_steps = [cur.canonical]
    if same_branch_target:
        train_steps.append(same_branch_target)
    note = (
        f"Upgrade on train {cur.branch_str} to {same_branch_target} (or Cisco Suggested Release)."
        if same_branch_target
        else "No active advisory match on current version; confirm against Cisco Software Checker."
    )
    return {
        "target_version": same_branch_target,
        "same_branch_target": same_branch_target,
        "requires_train_upgrade": False,
        "train_steps": train_steps,
        "needs_official_path_check": False,
        "upgrade_tool_url": "https://sec.cloudapps.cisco.com/security/center/softwarechecker.x",
        "note": note,
    }
