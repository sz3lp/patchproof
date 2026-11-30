"""Fleet evaluation engine: deterministic CVE matching, exposure verdict, and upgrade guidance."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .upgrade_paths import compute_upgrade_guidance
from .versioning import version_matches_range


def evaluate_exposure(asset: dict[str, Any], advisory: dict[str, Any]) -> dict[str, str]:
    """Cross-reference advisory attack surface against device config flags."""
    surfaces = advisory.get("exposure_surfaces") or []
    ssl_vpn = asset.get("ssl_vpn_enabled")
    wan_admin = asset.get("wan_admin_exposed")

    # If neither config flag is known (e.g. plain CSV without exposure flags)
    if ssl_vpn is None and wan_admin is None:
        return {
            "exposure_status": "UNVERIFIED",
            "exposure_reason": "Config not inspected; verify manually or drop .conf backup locally.",
        }

    # If advisory explicitly targets SSL-VPN or WAN management
    if "ssl-vpn" in surfaces and "wan-mgmt" not in surfaces:
        if ssl_vpn is True:
            return {
                "exposure_status": "EXPOSED",
                "exposure_reason": "SSL-VPN is enabled in device config.",
            }
        if ssl_vpn is False:
            return {
                "exposure_status": "MITIGATED_BY_CONFIG",
                "exposure_reason": "SSL-VPN appears disabled in config.",
            }

    if "wan-mgmt" in surfaces and "ssl-vpn" not in surfaces:
        if wan_admin is True:
            protos = ", ".join(asset.get("wan_exposed_protocols") or ["admin"])
            return {
                "exposure_status": "EXPOSED",
                "exposure_reason": f"WAN admin access ({protos}) enabled on external interface.",
            }
        if wan_admin is False:
            return {
                "exposure_status": "MITIGATED_BY_CONFIG",
                "exposure_reason": "WAN administrative protocols not enabled on WAN interface.",
            }

    if "ssl-vpn" in surfaces or "wan-mgmt" in surfaces:
        if ssl_vpn is True or wan_admin is True:
            reasons = []
            if ssl_vpn is True and "ssl-vpn" in surfaces:
                reasons.append("SSL-VPN enabled")
            if wan_admin is True and "wan-mgmt" in surfaces:
                reasons.append("WAN admin access enabled")
            if reasons:
                return {
                    "exposure_status": "EXPOSED",
                    "exposure_reason": "; ".join(reasons) + ".",
                }
        if ssl_vpn is False and wan_admin is False:
            return {
                "exposure_status": "MITIGATED_BY_CONFIG",
                "exposure_reason": "Both SSL-VPN and WAN admin exposure appear disabled.",
            }

    return {
        "exposure_status": "POTENTIALLY_AFFECTED",
        "exposure_reason": "Advisory affects version regardless of SSL-VPN/WAN admin state.",
    }


def evaluate_asset(asset: dict[str, Any], advisories: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate a single firewall/network device against the advisory catalog."""
    vendor = asset.get("vendor", "unknown")
    product = asset.get("product", "unknown")
    version = asset.get("version", "")

    product_advisories = [
        a for a in advisories
        if a.get("vendor") == vendor and product in (a.get("products") or [])
    ]

    matches: list[dict[str, Any]] = []
    for adv in product_advisories:
        ranges = [
            r for r in (adv.get("affected_ranges") or [])
            if not r.get("product") or r["product"] == product
        ]
        if any(version_matches_range(version, r) for r in ranges):
            exp = evaluate_exposure(asset, adv)
            matches.append({
                "cve_id": adv["cve_id"],
                "title": adv["title"],
                "summary": adv.get("summary", ""),
                "severity": adv.get("severity") or ("CRITICAL" if adv.get("is_kev") else "MEDIUM"),
                "cvss_score": adv.get("cvss_score"),
                "is_kev": bool(adv.get("is_kev")),
                "kev_due_date": adv.get("kev_due_date", ""),
                "kev_ransomware": adv.get("kev_ransomware", "Unknown"),
                "advisory_id": adv.get("advisory_id", ""),
                "advisory_url": adv.get("advisory_url", ""),
                "nvd_url": adv.get("nvd_url", ""),
                "exposure_surfaces": adv.get("exposure_surfaces", []),
                "exposure_status": exp["exposure_status"],
                "exposure_reason": exp["exposure_reason"],
            })

    matches.sort(
        key=lambda m: (
            1 if m["is_kev"] else 0,
            1 if m["exposure_status"] == "EXPOSED" else 0,
            m["cvss_score"] or 0.0,
        ),
        reverse=True,
    )

    kev_count = sum(1 for m in matches if m["is_kev"])
    exposed_count = sum(1 for m in matches if m["exposure_status"] == "EXPOSED")
    crit_high_count = sum(
        1 for m in matches if (m["severity"] in ("CRITICAL", "HIGH") or (m["cvss_score"] or 0) >= 7.0)
    )

    if kev_count > 0 or exposed_count > 0:
        risk_tier = "CRITICAL"
    elif crit_high_count > 0:
        risk_tier = "HIGH"
    elif matches:
        risk_tier = "MEDIUM"
    else:
        risk_tier = "PASS"

    upgrade = compute_upgrade_guidance(
        vendor=vendor,
        product=product,
        model=asset.get("model", ""),
        current_version=version,
        matched_advisories=[
            a for a in product_advisories if a["cve_id"] in {m["cve_id"] for m in matches}
        ],
        all_product_advisories=product_advisories,
    )

    return {
        **asset,
        "risk_tier": risk_tier,
        "matched_count": len(matches),
        "kev_count": kev_count,
        "exposed_count": exposed_count,
        "matches": matches,
        "upgrade": upgrade,
    }


def evaluate_fleet(assets: list[dict[str, Any]], bundle: dict[str, Any]) -> dict[str, Any]:
    """Evaluate all assets in an MSP fleet and build summary metrics for reporting."""
    advisories = bundle.get("advisories") or []
    results = [evaluate_asset(a, advisories) for a in assets]

    results.sort(
        key=lambda r: (
            {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "PASS": 1}.get(r["risk_tier"], 0),
            r["kev_count"],
            r["matched_count"],
        ),
        reverse=True,
    )

    return {
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "advisory_bundle_generated_at": bundle.get("generated_at", ""),
        "summary": {
            "total_devices": len(results),
            "critical_devices": sum(1 for r in results if r["risk_tier"] == "CRITICAL"),
            "high_devices": sum(1 for r in results if r["risk_tier"] == "HIGH"),
            "passing_devices": sum(1 for r in results if r["risk_tier"] == "PASS"),
            "total_kev_hits": sum(r["kev_count"] for r in results),
            "total_exposed_hits": sum(r["exposed_count"] for r in results),
            "exposed_devices": sum(1 for r in results if r["exposed_count"] > 0),
        },
        "devices": results,
    }
