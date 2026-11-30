"""Tests for local-first config parsing, secret stripping, and CSV import."""

from patchproof.config_parser import (
    parse_config_text,
    parse_fleet_csv,
    sanitize_config_text,
)


SAMPLE_FORTIGATE_CONF = """#config-version=FGT60F-7.2.4-FW-build1396-230315:opmode=0:vdom=0:user=admin
#conf_file_ver=140844615887513
config system global
    set hostname "FW-ACME-60F"
end
config system interface
    edit "wan1"
        set vdom "root"
        set role wan
        set allowaccess ping https ssh
    next
    edit "internal"
        set allowaccess ping https ssh fgfm
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC SH2abcdef1234567890supersecret
    next
end
config vpn ssl settings
    set status enable
    set source-interface "wan1"
    set port 10443
end
config vpn ipsec phase1-interface
    edit "HQ-TUN"
        set psksecret ENC MyTopSecretPSK123456
    next
end
"""


def test_secret_sanitization_strips_enc_and_psks():
    sanitized = sanitize_config_text(SAMPLE_FORTIGATE_CONF)
    assert "SH2abcdef1234567890supersecret" not in sanitized
    assert "MyTopSecretPSK123456" not in sanitized
    assert "[REDACTED]" in sanitized
    assert "FW-ACME-60F" in sanitized


def test_parse_fortigate_conf_extracts_model_version_and_exposures():
    parsed = parse_config_text(SAMPLE_FORTIGATE_CONF, client="Acme Corp")
    assert parsed["client"] == "Acme Corp"
    assert parsed["hostname"] == "FW-ACME-60F"
    assert parsed["vendor"] == "fortinet"
    assert parsed["product"] == "fortios"
    assert parsed["model"] == "FGT60F"
    assert parsed["version"] == "7.2.4"
    assert parsed["build"] == "1396"
    assert parsed["ssl_vpn_enabled"] is True
    assert parsed["wan_admin_exposed"] is True
    assert set(parsed["wan_exposed_protocols"]) == {"https", "ssh"}
    assert parsed["unrestricted_admin_trusthosts"] is True


def test_parse_cisco_asa_running_config():
    asa_conf = """ASA Version 9.16(4)
hostname ASA-CLINIC-01
Hardware: ASA5516, 8192 MB RAM
enable secret 5 $1$xyz$AbCdEfGhIjKlMnOpQrStUv
http 0.0.0.0 0.0.0.0 outside
webvpn
 enable outside
"""
    sanitized = sanitize_config_text(asa_conf)
    assert "$1$xyz$AbCdEfGhIjKlMnOpQrStUv" not in sanitized
    parsed = parse_config_text(asa_conf, client="Clinic")
    assert parsed["vendor"] == "cisco"
    assert parsed["product"] == "cisco_asa"
    assert parsed["version"] == "9.16(4)"
    assert parsed["ssl_vpn_enabled"] is True
    assert parsed["wan_admin_exposed"] is True


def test_parse_fleet_csv_maps_flexible_headers():
    csv_txt = """Customer,Device Name,Manufacturer,Hardware Model,Firmware Version,SSL VPN,WAN Admin
Northstar,FW-NS,Fortinet,FortiGate-100F,7.4.3,false,false
Harbor,ASA-HB,Cisco,ASA 5516-X,9.18.4,true,false
"""
    assets = parse_fleet_csv(csv_txt)
    assert len(assets) == 2
    assert assets[0]["vendor"] == "fortinet"
    assert assets[0]["product"] == "fortios"
    assert assets[0]["ssl_vpn_enabled"] is False
    assert assets[1]["vendor"] == "cisco"
    assert assets[1]["product"] == "cisco_asa"
    assert assets[1]["ssl_vpn_enabled"] is True


def test_firepower_without_ftd_label_maps_to_cisco_ftd():
    csv_txt = """client,hostname,vendor,model,version
Metro Clinic,FP-METRO,Cisco,Firepower 1120,7.2.5
"""
    assets = parse_fleet_csv(csv_txt)
    assert len(assets) == 1
    assert assets[0]["vendor"] == "cisco"
    assert assets[0]["product"] == "cisco_ftd"


def test_fortigate_snippet_without_system_global_still_extracts_hostname():
    snippet = """#config-version=FGT60F-7.2.4-FW-build1396
set hostname "FW-SNIPPET"
set password ENC TopSecretDemo123456789
config vpn ssl settings
set status enable
set source-interface "wan1"
end"""
    parsed = parse_config_text(snippet, client="Snippet Client")
    assert parsed["hostname"] == "FW-SNIPPET"
    assert parsed["version"] == "7.2.4"
    assert parsed["ssl_vpn_enabled"] is True
