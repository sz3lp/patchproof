"""Live official feed ingestion for CISA KEV, FortiGuard PSIRT CSAF/RSS, Cisco PSIRT, and NVD 2.0."""

from __future__ import annotations

import json
import os
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import requests

from .versioning import parse_fortinet_csaf_expr, parse_version

USER_AGENT = "PatchProof-Sync/0.1 (https://github.com/patchproof)"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FORTIGUARD_RSS_URL = "https://www.fortiguard.com/rss/ir.xml"
CISCO_RSS_URL = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

TARGET_CPES = [
    ("fortinet", "fortios", "cpe:2.3:o:fortinet:fortios"),
    ("cisco", "cisco_asa", "cpe:2.3:o:cisco:adaptive_security_appliance_software"),
    ("cisco", "cisco_ftd", "cpe:2.3:a:cisco:secure_firewall_threat_defense"),
    ("cisco", "cisco_ftd", "cpe:2.3:a:cisco:firepower_threat_defense"),
    ("cisco", "cisco_ios_xe", "cpe:2.3:o:cisco:ios_xe"),
]


def extract_exposure_surfaces(text: str) -> list[str]:
    """Deterministically tag likely attack surfaces from official advisory summaries."""
    t = (text or "").lower()
    surfaces: list[str] = []
    if any(k in t for k in ("ssl-vpn", "ssl vpn", "sslvpn", "webvpn", "anyconnect")):
        surfaces.append("ssl-vpn")
    if any(k in t for k in ("administrative interface", "management interface", "gui", "http", "https", "web-based management", "web ui", "fgfm")):
        surfaces.append("wan-mgmt")
    if any(k in t for k in ("ike", "ipsec", "vpn tunnel")):
        surfaces.append("ike-vpn")
    if any(k in t for k in ("cli", "ssh")):
        surfaces.append("cli-admin")
    return surfaces


def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    return s


def fetch_cisa_kev(session: Optional[requests.Session] = None) -> dict[str, dict[str, Any]]:
    """Download CISA KEV catalog and index Fortinet & Cisco entries by CVE ID."""
    sess = session or _session()
    resp = sess.get(CISA_KEV_URL, timeout=20)
    resp.raise_for_status()
    payload = resp.json()

    indexed: dict[str, dict[str, Any]] = {}
    for v in payload.get("vulnerabilities", []):
        vendor = (v.get("vendorProject") or "").lower()
        if "fortinet" not in vendor and "cisco" not in vendor:
            continue
        cve_id = (v.get("cveID") or "").strip().upper()
        if not cve_id:
            continue
        notes = v.get("notes") or ""
        fg_urls = re.findall(r"https://fortiguard\.fortinet\.com/psirt/FG-IR-\d+-\d+", notes)
        cisco_urls = re.findall(
            r"https://sec\.cloudapps\.cisco\.com/security/center/content/CiscoSecurityAdvisory/[^\s;]+",
            notes,
        )
        indexed[cve_id] = {
            "cve_id": cve_id,
            "vendor": "fortinet" if "fortinet" in vendor else "cisco",
            "product_label": v.get("product") or "",
            "title": v.get("vulnerabilityName") or cve_id,
            "summary": v.get("shortDescription") or "",
            "date_added": v.get("dateAdded") or "",
            "due_date": v.get("dueDate") or "",
            "known_ransomware": v.get("knownRansomwareCampaignUse") or "Unknown",
            "forensic_triage": v.get("forensicTriage") == "Yes",
            "advisory_url": (fg_urls or cisco_urls or [""])[0],
            "fg_urls": fg_urls,
            "cisco_urls": cisco_urls,
        }
    return indexed


def parse_fortinet_csaf(csaf: dict[str, Any], advisory_url: str = "") -> list[dict[str, Any]]:
    """Parse a Fortinet CSAF 2.0 JSON document into normalized advisory dicts."""
    doc = csaf.get("document") or {}
    tracking = doc.get("tracking") or {}
    advisory_id = tracking.get("id") or ""
    pub_date = (tracking.get("current_release_date") or tracking.get("initial_release_date") or "")[:10]
    if not advisory_url:
        for ref in doc.get("references") or []:
            u = ref.get("url") or ""
            if "fortiguard.fortinet.com/psirt/" in u:
                advisory_url = u
                break

    out: list[dict[str, Any]] = []
    for vuln in csaf.get("vulnerabilities") or []:
        cve_id = (vuln.get("cve") or "").strip().upper()
        if not cve_id:
            continue
        status = vuln.get("product_status") or {}
        known_affected = status.get("known_affected") or []
        known_not_affected = status.get("known_not_affected") or []

        affected_ranges: list[dict] = []
        for expr in known_affected:
            parsed = parse_fortinet_csaf_expr(expr)
            if parsed:
                affected_ranges.append(parsed)

        fixed_versions: list[dict] = []
        for expr in known_not_affected:
            parsed = parse_fortinet_csaf_expr(expr)
            if parsed and parsed.get("exact_versions"):
                for v in parsed["exact_versions"]:
                    pv = parse_version(v)
                    fixed_versions.append({
                        "product": "fortios",
                        "branch": pv.branch_str if pv else None,
                        "version": v,
                    })

        if not affected_ranges and not fixed_versions:
            continue

        summary = ""
        for n in vuln.get("notes") or []:
            if n.get("category") == "summary" and n.get("text"):
                summary = n["text"].strip()
                break

        cvss_score = None
        cvss_vector = ""
        severity = ""
        for sc in vuln.get("scores") or []:
            cv3 = sc.get("cvss_v3") or {}
            if cv3.get("baseScore") is not None:
                cvss_score = float(cv3["baseScore"])
                cvss_vector = cv3.get("vectorString") or ""
                severity = (cv3.get("baseSeverity") or "").upper()
                break

        title = vuln.get("title") or doc.get("title") or cve_id
        out.append({
            "cve_id": cve_id,
            "vendor": "fortinet",
            "products": ["fortios"],
            "title": title,
            "summary": summary,
            "severity": severity,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "published": pub_date,
            "advisory_id": advisory_id,
            "advisory_url": advisory_url or f"https://fortiguard.fortinet.com/psirt/{advisory_id}",
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "exposure_surfaces": extract_exposure_surfaces(f"{title} {summary}"),
            "affected_ranges": affected_ranges,
            "fixed_versions": fixed_versions,
            "source": "fortiguard_csaf",
        })
    return out


def fetch_fortiguard_psirt(
    kev_entries: dict[str, dict[str, Any]],
    session: Optional[requests.Session] = None,
    max_rss_items: int = 30,
) -> dict[str, dict[str, Any]]:
    """Fetch recent FortiGuard RSS + Fortinet KEV advisories via official CSAF JSON files."""
    sess = session or _session()
    advisory_urls: set[str] = set()

    for entry in kev_entries.values():
        if entry["vendor"] == "fortinet":
            for u in entry.get("fg_urls") or []:
                advisory_urls.add(u)

    try:
        rss_resp = sess.get(FORTIGUARD_RSS_URL, timeout=15)
        rss_resp.raise_for_status()
        root = ET.fromstring(rss_resp.content)
        for item in root.findall(".//item")[:max_rss_items]:
            link = (item.findtext("link") or "").strip()
            if link.startswith("https://fortiguard.fortinet.com/psirt/"):
                advisory_urls.add(link)
    except Exception:
        pass

    by_cve: dict[str, dict[str, Any]] = {}
    for adv_url in sorted(advisory_urls):
        try:
            page = sess.get(adv_url, timeout=15)
            if page.status_code != 200:
                continue
            csaf_matches = re.findall(
                r"https://filestore\.fortinet\.com/fortiguard/psirt/csaf_[^\"'\s]+\.json",
                page.text,
            )
            if not csaf_matches:
                continue
            csaf_resp = sess.get(csaf_matches[0], timeout=15)
            if csaf_resp.status_code != 200:
                continue
            for parsed in parse_fortinet_csaf(csaf_resp.json(), advisory_url=adv_url):
                by_cve[parsed["cve_id"]] = parsed
        except Exception:
            continue
    return by_cve


def _clean_cpe_ver(val: Optional[str]) -> Optional[str]:
    if not val:
        return val
    return val.replace("\\", "")


def _parse_nvd_cpe_range(product_key: str, cm: dict[str, Any]) -> Optional[dict]:
    if not cm.get("vulnerable", False):
        return None
    criteria = cm.get("criteria") or ""
    parts = criteria.split(":")
    exact_ver = _clean_cpe_ver(parts[5]) if len(parts) > 5 else "*"

    min_incl = _clean_cpe_ver(cm.get("versionStartIncluding"))
    min_excl = _clean_cpe_ver(cm.get("versionStartExcluding"))
    max_incl = _clean_cpe_ver(cm.get("versionEndIncluding"))
    max_excl = _clean_cpe_ver(cm.get("versionEndExcluding"))

    if exact_ver not in ("*", "-", "") and not any((min_incl, min_excl, max_incl, max_excl)):
        pv = parse_version(exact_ver)
        return {
            "product": product_key,
            "branch": pv.branch_str if pv else None,
            "exact_versions": [exact_ver],
            "raw_expr": criteria,
        }

    if not any((min_incl, min_excl, max_incl, max_excl)):
        return None

    # Determine branch when bounded by a single branch (e.g. 9.18 -> 9.18.4.96, or None -> 7.0.11)
    branch = None
    ref_v = max_excl or max_incl or min_incl or min_excl
    if ref_v:
        pv = parse_version(ref_v)
        if pv:
            branch = pv.branch_str

    # Guard against NVD entries that specify versionStartIncluding without any upper bound:
    # if min_incl exists without max_incl/max_excl, bind to that exact version or branch?
    # Keep exact if both are present, or if only min_incl is present treat as exact single version to avoid false positives.
    if (min_incl or min_excl) and not (max_incl or max_excl):
        v = min_incl or min_excl
        pv = parse_version(v)
        return {
            "product": product_key,
            "branch": pv.branch_str if pv else branch,
            "exact_versions": [v],
            "raw_expr": f"{criteria} (open upper bound clamped to {v})",
        }

    return {
        "product": product_key,
        "branch": branch,
        "min_incl": min_incl,
        "min_excl": min_excl,
        "max_incl": max_incl,
        "max_excl": max_excl,
        "raw_expr": criteria,
    }


def parse_nvd_cve_item(cve_obj: dict[str, Any], vendor: str, product_key: str) -> Optional[dict[str, Any]]:
    """Parse one NVD 2.0 CVE item into normalized advisory dict."""
    cve_id = (cve_obj.get("id") or "").strip().upper()
    if not cve_id:
        return None

    cpe_prefix_map = {
        "fortios": ("fortinet:fortios",),
        "cisco_asa": ("cisco:adaptive_security_appliance_software",),
        "cisco_ftd": ("cisco:secure_firewall_threat_defense", "cisco:firepower_threat_defense"),
        "cisco_ios_xe": ("cisco:ios_xe",),
    }
    prefixes = cpe_prefix_map.get(product_key, ())

    affected_ranges: list[dict] = []
    fixed_versions: list[dict] = []
    for cfg in cve_obj.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                crit = (cm.get("criteria") or "").lower()
                if prefixes and not any(p in crit for p in prefixes):
                    continue
                rng = _parse_nvd_cpe_range(product_key, cm)
                if rng:
                    affected_ranges.append(rng)
                    if rng.get("max_excl"):
                        pv = parse_version(rng["max_excl"])
                        fixed_versions.append({
                            "product": product_key,
                            "branch": pv.branch_str if pv else rng.get("branch"),
                            "version": rng["max_excl"],
                        })

    if not affected_ranges:
        return None

    summary = ""
    for d in cve_obj.get("descriptions") or []:
        if d.get("lang") == "en":
            summary = d.get("value") or ""
            break

    cvss_score = None
    cvss_vector = ""
    severity = ""
    metrics = cve_obj.get("metrics") or {}
    for metric_key in ("cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(metric_key) or []
        if arr:
            cv3 = arr[0].get("cvssData") or {}
            cvss_score = cv3.get("baseScore")
            cvss_vector = cv3.get("vectorString") or ""
            severity = (cv3.get("baseSeverity") or "").upper()
            break

    advisory_url = ""
    advisory_id = ""
    for ref in cve_obj.get("references") or []:
        u = ref.get("url") or ""
        if "fortiguard.fortinet.com/psirt/" in u or "sec.cloudapps.cisco.com/security/center/content/" in u:
            advisory_url = u
            advisory_id = u.rstrip("/").split("/")[-1]
            break

    pub = (cve_obj.get("published") or "")[:10]
    return {
        "cve_id": cve_id,
        "vendor": vendor,
        "products": [product_key],
        "title": f"{cve_id} ({product_key})",
        "summary": summary,
        "severity": severity,
        "cvss_score": float(cvss_score) if cvss_score is not None else None,
        "cvss_vector": cvss_vector,
        "published": pub,
        "advisory_id": advisory_id or cve_id,
        "advisory_url": advisory_url or f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "exposure_surfaces": extract_exposure_surfaces(summary),
        "affected_ranges": affected_ranges,
        "fixed_versions": fixed_versions,
        "source": "nvd_2.0",
    }


def fetch_nvd_for_target_cpes(
    session: Optional[requests.Session] = None,
    api_key: Optional[str] = None,
    min_year: int = 2021,
) -> list[dict[str, Any]]:
    """Fetch CVEs for target Fortinet/Cisco CPEs from NVD 2.0 API cleanly."""
    sess = session or _session()
    key = api_key or os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": key} if key else {}
    delay = 0.7 if key else 6.2  # Respect NVD public rate limits cleanly

    collected: list[dict[str, Any]] = []
    for idx, (vendor, product_key, cpe) in enumerate(TARGET_CPES):
        start_index = 0
        while True:
            params = {
                "virtualMatchString": cpe,
                "resultsPerPage": 1000,
                "startIndex": start_index,
            }
            resp = sess.get(NVD_API_URL, params=params, headers=headers, timeout=30)
            if resp.status_code == 429:
                time.sleep(10)
                resp = sess.get(NVD_API_URL, params=params, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()
            vulns = data.get("vulnerabilities") or []
            for item in vulns:
                cve_obj = item.get("cve") or {}
                pub_year_str = (cve_obj.get("published") or "")[:4]
                if pub_year_str.isdigit() and int(pub_year_str) < min_year:
                    continue
                parsed = parse_nvd_cve_item(cve_obj, vendor, product_key)
                if parsed:
                    collected.append(parsed)

            total = data.get("totalResults", 0)
            start_index += len(vulns)
            if not vulns or start_index >= total:
                break
            time.sleep(delay)

        if idx < len(TARGET_CPES) - 1:
            time.sleep(delay)

    return collected


def compact_advisory_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Strip unused raw CPE strings and merge per-branch exact_versions to keep browser payload small."""
    merged_exact: dict[tuple[Optional[str], Optional[str]], list[str]] = {}
    seen_bounds: set[str] = set()
    new_ranges: list[dict[str, Any]] = []

    for r in rec.get("affected_ranges") or []:
        rc = {k: v for k, v in r.items() if k != "raw_expr" and v is not None}
        exact_vers = rc.get("exact_versions") or []
        has_bounds = any(rc.get(k) for k in ("min_incl", "min_excl", "max_incl", "max_excl", "all_on_branch"))
        if exact_vers and not has_bounds:
            key = (rc.get("product"), rc.get("branch"))
            merged_exact.setdefault(key, []).extend(exact_vers)
        else:
            sig = json.dumps(rc, sort_keys=True)
            if sig not in seen_bounds:
                seen_bounds.add(sig)
                new_ranges.append(rc)

    for (prod, br), vers in merged_exact.items():
        dedup = list(dict.fromkeys(vers))
        item: dict[str, Any] = {"exact_versions": dedup}
        if prod is not None:
            item["product"] = prod
        if br is not None:
            item["branch"] = br
        new_ranges.append(item)

    seen_fix: set[str] = set()
    new_fix: list[dict[str, Any]] = []
    for f in rec.get("fixed_versions") or []:
        sig = json.dumps(f, sort_keys=True)
        if sig not in seen_fix:
            seen_fix.add(sig)
            new_fix.append(f)

    out = dict(rec)
    out["affected_ranges"] = new_ranges
    out["fixed_versions"] = new_fix
    return out


def sync_all_advisories(
    output_path: Optional[Path] = None,
    min_year: int = 2022,
    skip_nvd: bool = False,
    api_key: Optional[str] = None,
) -> dict[str, Any]:
    """Synchronize CISA KEV, FortiGuard PSIRT CSAF, and NVD 2.0 into unified advisories.json."""
    sess = _session()
    nvd_key = api_key or os.environ.get("NVD_API_KEY", "").strip()
    kev = fetch_cisa_kev(session=sess)
    fg_csaf = fetch_fortiguard_psirt(kev, session=sess)

    merged: dict[str, dict[str, Any]] = {}

    # 1. Start with NVD records (broad coverage across FortiOS, ASA, FTD, IOS-XE)
    if not skip_nvd:
        for rec in fetch_nvd_for_target_cpes(session=sess, api_key=nvd_key, min_year=min_year):
            cid = rec["cve_id"]
            if cid not in merged:
                merged[cid] = rec
            else:
                # Merge products / ranges (e.g., ASA + FTD sharing one CVE)
                for p in rec["products"]:
                    if p not in merged[cid]["products"]:
                        merged[cid]["products"].append(p)
                merged[cid]["affected_ranges"].extend(rec["affected_ranges"])
                merged[cid]["fixed_versions"].extend(rec["fixed_versions"])

    # 2. Override FortiOS ranges with official FortiGuard PSIRT CSAF when present
    for cid, fg_rec in fg_csaf.items():
        if cid in merged:
            # Keep non-fortios ranges if any, replace fortios ranges with official CSAF
            other_ranges = [r for r in merged[cid]["affected_ranges"] if r.get("product") != "fortios"]
            other_fixed = [f for f in merged[cid]["fixed_versions"] if f.get("product") != "fortios"]
            merged[cid]["affected_ranges"] = fg_rec["affected_ranges"] + other_ranges
            merged[cid]["fixed_versions"] = fg_rec["fixed_versions"] + other_fixed
            merged[cid]["advisory_id"] = fg_rec["advisory_id"] or merged[cid]["advisory_id"]
            merged[cid]["advisory_url"] = fg_rec["advisory_url"] or merged[cid]["advisory_url"]
            if fg_rec["cvss_score"] is not None:
                merged[cid]["cvss_score"] = fg_rec["cvss_score"]
                merged[cid]["severity"] = fg_rec["severity"]
            merged[cid]["source"] = "fortiguard_csaf"
        else:
            merged[cid] = fg_rec

    # 3. Also ensure every Fortinet/Cisco KEV CVE that predates min_year is fetched & enriched
    missing_kev_cves = [
        cid for cid, k in kev.items()
        if cid not in merged and any(
            kw in (k["product_label"] + " " + k["summary"]).lower()
            for kw in ("fortios", "asa", "ftd", "firepower", "ios xe", "ios-xe", "secure firewall")
        )
    ]
    if not skip_nvd and missing_kev_cves:
        key = nvd_key
        headers = {"apiKey": key} if key else {}
        delay = 0.7 if key else 6.2
        for cid in missing_kev_cves[:25]:
            try:
                r = sess.get(NVD_API_URL, params={"cveId": cid}, headers=headers, timeout=20)
                if r.status_code == 200:
                    vulns = r.json().get("vulnerabilities") or []
                    if vulns:
                        cve_obj = vulns[0].get("cve") or {}
                        kinfo = kev[cid]
                        txt = (kinfo["product_label"] + " " + kinfo["summary"]).lower()
                        pkey = (
                            "fortios" if "fortios" in txt
                            else "cisco_ftd" if ("ftd" in txt or "firepower" in txt)
                            else "cisco_ios_xe" if ("ios xe" in txt or "ios-xe" in txt)
                            else "cisco_asa"
                        )
                        parsed = parse_nvd_cve_item(cve_obj, kinfo["vendor"], pkey)
                        if parsed:
                            merged[cid] = parsed
                time.sleep(delay)
            except Exception:
                continue

    # 4. Apply CISA KEV flags across all merged advisories
    for cid, rec in merged.items():
        k = kev.get(cid)
        if k:
            rec["is_kev"] = True
            rec["kev_date_added"] = k["date_added"]
            rec["kev_due_date"] = k["due_date"]
            rec["kev_ransomware"] = k["known_ransomware"]
            rec["kev_forensic_triage"] = k["forensic_triage"]
            if k["advisory_url"] and "nvd.nist.gov" in rec["advisory_url"]:
                rec["advisory_url"] = k["advisory_url"]
        else:
            rec["is_kev"] = False
            rec["kev_date_added"] = ""
            rec["kev_due_date"] = ""
            rec["kev_ransomware"] = "Unknown"
            rec["kev_forensic_triage"] = False

    advisories_list = sorted(
        (compact_advisory_record(r) for r in merged.values()),
        key=lambda x: (
            1 if x["is_kev"] else 0,
            x["cvss_score"] or 0.0,
            x.get("published") or "",
        ),
        reverse=True,
    )

    bundle = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {
            "cisa_kev": CISA_KEV_URL,
            "fortiguard_rss": FORTIGUARD_RSS_URL,
            "nvd_api": NVD_API_URL,
        },
        "counts": {
            "total_advisories": len(advisories_list),
            "kev_advisories": sum(1 for a in advisories_list if a["is_kev"]),
            "fortinet": sum(1 for a in advisories_list if a["vendor"] == "fortinet"),
            "cisco": sum(1 for a in advisories_list if a["vendor"] == "cisco"),
        },
        "advisories": advisories_list,
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(bundle, separators=(",", ":")), encoding="utf-8")

    return bundle
