"""Local-first parser and secret sanitizer for FortiGate .conf, Cisco configs, and MSP CSVs."""

from __future__ import annotations

import csv
import io
import re
from typing import Optional


_FORTI_HEADER_RE = re.compile(
    r"^#config-version=([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+)-FW-build(\d+)",
    re.M,
)

_SECRET_LINE_RE = re.compile(
    r"^(\s*(?:set\s+(?:password|passwd|psksecret|secret|private-key|community|auth-pwd|priv-pwd|api-key|key|enc-algorithm)\s+).*|"
    r"\s*(?:enable\s+(?:secret|password)|username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:secret|password)|snmp-server\s+community|pre-shared-key)\s+.*)$",
    re.I | re.M,
)


def sanitize_config_text(raw_text: str) -> str:
    """Strip credentials, PSKs, ENC blobs, and community strings from raw firewall configs."""
    if not raw_text:
        return ""
    # Replace ENC secrets and sensitive set lines
    sanitized = _SECRET_LINE_RE.sub(
        lambda m: re.sub(r"(\s+(?:ENC\s+)?)\S.*$", r"\1[REDACTED]", m.group(0)),
        raw_text,
    )
    sanitized = re.sub(r"\bENC\s+[A-Za-z0-9+/=]{12,}", "ENC [REDACTED]", sanitized)
    return sanitized


def infer_vendor_and_product(
    vendor_hint: str = "",
    product_hint: str = "",
    model_hint: str = "",
    version_hint: str = "",
) -> tuple[str, str]:
    """Deterministically normalize (vendor, product) keys."""
    blob = f"{vendor_hint} {product_hint} {model_hint} {version_hint}".lower()

    if any(k in blob for k in ("fortinet", "fortigate", "fortios", "fgt", "fg-")):
        return ("fortinet", "fortios")

    if "cisco" in blob or any(k in blob for k in ("asa", "ftd", "firepower", "ios-xe", "ios xe", "catalyst", "isr", "asr")):
        if "ftd" in blob or "firepower threat defense" in blob or ("firepower" in blob and "asa" not in blob):
            return ("cisco", "cisco_ftd")
        if "ios-xe" in blob or "ios xe" in blob or "catalyst" in blob or "isr" in blob or "asr" in blob:
            return ("cisco", "cisco_ios_xe")
        if "asa" in blob:
            return ("cisco", "cisco_asa")
        if "ios" in blob:
            return ("cisco", "cisco_ios")
        return ("cisco", "cisco_asa")

    return ("unknown", "unknown")


def _extract_fortigate_block(text: str, section_header: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(section_header)}\s*$(.*?)(?:^end\s*$)",
        re.M | re.S,
    )
    m = pattern.search(text)
    return m.group(1) if m else ""


def parse_fortigate_conf(raw_text: str, client: str = "Default Client") -> dict:
    """Parse a FortiGate .conf backup into sanitized asset metadata + exposure flags."""
    hostname = "FortiGate-Unknown"
    model = "FortiGate"
    version = ""
    build = ""

    m_hdr = _FORTI_HEADER_RE.search(raw_text)
    if m_hdr:
        model = m_hdr.group(1)
        version = m_hdr.group(2)
        build = m_hdr.group(3)

    sys_global = _extract_fortigate_block(raw_text, "config system global")
    m_host = re.search(r'set\s+hostname\s+"?([^"\r\n]+)"?', sys_global) or re.search(
        r'^\s*set\s+hostname\s+"?([^"\r\n]+)"?', raw_text, re.M
    )
    if m_host:
        hostname = m_host.group(1).strip()

    # Exposure 1: SSL-VPN status
    ssl_block = _extract_fortigate_block(raw_text, "config vpn ssl settings")
    ssl_vpn_enabled = False
    if ssl_block:
        has_disable = bool(re.search(r"\bset\s+status\s+disable\b", ssl_block))
        has_enable = bool(re.search(r"\bset\s+status\s+enable\b", ssl_block))
        has_src_if = bool(re.search(r"\bset\s+source-interface\b", ssl_block))
        ssl_vpn_enabled = has_enable or (has_src_if and not has_disable)

    # Exposure 2: WAN administrative interface access (HTTP / HTTPS / SSH / FGFM)
    iface_block = _extract_fortigate_block(raw_text, "config system interface")
    wan_admin_exposed = False
    wan_exposed_protocols: list[str] = []
    if iface_block:
        # Split on edit "..."
        chunks = re.split(r"^\s*edit\s+\"([^\"]+)\"", iface_block, flags=re.M)
        for i in range(1, len(chunks), 2):
            if_name = chunks[i].lower()
            if_body = chunks[i + 1] if i + 1 < len(chunks) else ""
            is_wan = (
                "wan" in if_name
                or bool(re.search(r"\bset\s+role\s+wan\b", if_body, re.I))
                or if_name in ("port1", "external")
            )
            if not is_wan:
                continue
            m_acc = re.search(r"\bset\s+allowaccess\s+([^\r\n]+)", if_body, re.I)
            if m_acc:
                tokens = set(m_acc.group(1).lower().split())
                risky = sorted(tokens & {"https", "http", "ssh", "telnet", "fgfm"})
                if risky:
                    wan_admin_exposed = True
                    for r in risky:
                        if r not in wan_exposed_protocols:
                            wan_exposed_protocols.append(r)

    # Check if admins have trusthost restrictions
    admin_block = _extract_fortigate_block(raw_text, "config system admin")
    unrestricted_admin_trusthosts = False
    if admin_block:
        chunks = re.split(r"^\s*edit\s+\"([^\"]+)\"", admin_block, flags=re.M)
        for i in range(1, len(chunks), 2):
            body = chunks[i + 1] if i + 1 < len(chunks) else ""
            if "set trusthost1" not in body or re.search(r"set\s+trusthost\d+\s+0\.0\.0\.0\s+0\.0\.0\.0", body):
                unrestricted_admin_trusthosts = True

    return {
        "client": client,
        "hostname": hostname,
        "vendor": "fortinet",
        "product": "fortios",
        "model": model,
        "version": version,
        "build": build,
        "ssl_vpn_enabled": ssl_vpn_enabled,
        "wan_admin_exposed": wan_admin_exposed,
        "wan_exposed_protocols": wan_exposed_protocols,
        "unrestricted_admin_trusthosts": unrestricted_admin_trusthosts,
        "source_type": "fortigate_conf",
    }


def parse_cisco_config(raw_text: str, client: str = "Default Client") -> dict:
    """Parse Cisco ASA or IOS-XE running-config into sanitized asset metadata + exposure flags."""
    m_host = re.search(r"^\s*hostname\s+(\S+)", raw_text, re.M)
    hostname = m_host.group(1) if m_host else "Cisco-Unknown"

    product = "cisco_asa"
    version = ""
    model = "Cisco Firewall"

    m_asa = re.search(r"ASA\s+Version\s+([0-9.\(\)a-zA-Z]+)", raw_text, re.I)
    m_iosxe = re.search(r"^\s*version\s+(\d+\.\d+(?:\.\d+[a-z]?)*)", raw_text, re.M | re.I)
    if m_asa:
        product = "cisco_asa"
        version = m_asa.group(1)
        model = "Cisco ASA"
    elif m_iosxe:
        v = m_iosxe.group(1)
        product = "cisco_ios_xe" if int(v.split(".")[0]) >= 16 else "cisco_ios"
        version = v
        model = "Cisco IOS-XE" if product == "cisco_ios_xe" else "Cisco IOS"

    m_hw = re.search(r"(?:Hardware:|model\s+number\s*:)\s*([^\r\n,]+)", raw_text, re.I)
    if m_hw:
        model = m_hw.group(1).strip()

    # Exposure checks
    ssl_vpn_enabled = bool(
        re.search(r"^\s*webvpn\b", raw_text, re.M)
        and re.search(r"^\s*enable\s+outside\b", raw_text, re.M)
    )
    wan_exposed_protocols: list[str] = []
    if re.search(r"^\s*http\s+0\.0\.0\.0\s+0\.0\.0\.0\s+outside\b", raw_text, re.M):
        wan_exposed_protocols.append("https")
    if re.search(r"^\s*ssh\s+0\.0\.0\.0\s+0\.0\.0\.0\s+outside\b", raw_text, re.M):
        wan_exposed_protocols.append("ssh")
    if re.search(r"^\s*ip\s+http\s+(?:secure-)?server\b", raw_text, re.M):
        wan_exposed_protocols.append("http/https")

    return {
        "client": client,
        "hostname": hostname,
        "vendor": "cisco",
        "product": product,
        "model": model,
        "version": version,
        "build": "",
        "ssl_vpn_enabled": ssl_vpn_enabled,
        "wan_admin_exposed": bool(wan_exposed_protocols),
        "wan_exposed_protocols": wan_exposed_protocols,
        "unrestricted_admin_trusthosts": False,
        "source_type": "cisco_conf",
    }


def parse_config_text(raw_text: str, client: str = "Default Client") -> dict:
    """Auto-detect FortiGate vs Cisco config and return sanitized asset record."""
    if _FORTI_HEADER_RE.search(raw_text) or "config system global" in raw_text:
        return parse_fortigate_conf(raw_text, client=client)
    return parse_cisco_config(raw_text, client=client)


def _pick_col(row_lower: dict[str, str], keys: tuple[str, ...]) -> str:
    for k in keys:
        if k in row_lower and row_lower[k]:
            return row_lower[k].strip()
    return ""


def _parse_bool_flag(val: str) -> Optional[bool]:
    if not val:
        return None
    v = val.strip().lower()
    if v in ("true", "yes", "1", "enabled", "open", "exposed"):
        return True
    if v in ("false", "no", "0", "disabled", "closed"):
        return False
    return None


def parse_fleet_csv(csv_text: str) -> list[dict]:
    """Parse Auvik / Domotz / RMM / generic firewall inventory CSV into normalized asset dicts."""
    if not csv_text or not csv_text.strip():
        return []
    reader = csv.DictReader(io.StringIO(csv_text.strip()))
    assets: list[dict] = []
    for idx, row in enumerate(reader, 1):
        norm = {str(k).strip().lower().replace(" ", "_"): (v or "").strip() for k, v in row.items() if k is not None}
        hostname = _pick_col(norm, ("hostname", "device", "device_name", "name", "asset", "firewall")) or f"Device-{idx}"
        client = _pick_col(norm, ("client", "customer", "site", "tenant", "company", "organization")) or "Default Client"
        vendor_raw = _pick_col(norm, ("vendor", "manufacturer", "make"))
        product_raw = _pick_col(norm, ("product", "os", "platform", "firmware_type"))
        model = _pick_col(norm, ("model", "hardware", "hardware_model")) or product_raw or "Firewall"
        version = _pick_col(norm, ("version", "firmware", "firmware_version", "os_version", "software_version"))
        if not version:
            continue

        vendor, product = infer_vendor_and_product(vendor_raw, product_raw, model, version)
        ssl_vpn = _parse_bool_flag(_pick_col(norm, ("ssl_vpn", "ssl_vpn_enabled", "sslvpn")))
        wan_exp = _parse_bool_flag(_pick_col(norm, ("wan_admin", "wan_admin_exposed", "wan_exposed")))

        assets.append({
            "client": client,
            "hostname": hostname,
            "vendor": vendor,
            "product": product,
            "model": model,
            "version": version,
            "build": "",
            "ssl_vpn_enabled": ssl_vpn,
            "wan_admin_exposed": wan_exp,
            "wan_exposed_protocols": ["configured"] if wan_exp else [],
            "unrestricted_admin_trusthosts": False,
            "source_type": "csv",
        })
    return assets
