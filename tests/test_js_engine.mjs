import test from "node:test";
import assert from "node:assert/strict";
import core from "../web/vendor_core.js";

test("parses FortiOS and Cisco ASA/IOS-XE versions deterministically", () => {
  const f1 = core.parseVersion("FortiOS v7.2.4,build1396");
  const f2 = core.parseVersion("7.2.10");
  assert.equal(f1.canonical, "7.2.4");
  assert.equal(core.compareParsedVersions(f1, f2), -1);

  const a1 = core.parseVersion("9.16(4)");
  const a2 = core.parseVersion("9.16.4.104");
  assert.equal(core.compareParsedVersions(a1, a2), -1);

  const x1 = core.parseVersion("17.9.4");
  const x2 = core.parseVersion("17.9.4a");
  assert.equal(core.compareParsedVersions(x1, x2), -1);
});

test("bounded NVD range does not false-positive across different branches", () => {
  const rng = { product: "cisco_asa", branch: "9.16", max_excl: "9.16.4.104" };
  assert.equal(core.versionMatchesRange("9.16(4)", rng), true);
  assert.equal(core.versionMatchesRange("9.16.4.104", rng), false);
  assert.equal(core.versionMatchesRange("9.18.4.50", rng), false);
});

test("strips passwords, ENC blobs, and PSKs locally in browser", () => {
  const raw = `#config-version=FGT60F-7.2.4-FW-build1396-230315
config system global
    set hostname "FW-TEST"
end
config system admin
    edit "admin"
        set password ENC SH2topsecretvalue123456
    next
end
config vpn ssl settings
    set status enable
    set source-interface "wan1"
end
config system interface
    edit "wan1"
        set role wan
        set allowaccess ping https
    next
end`;

  const sanitized = core.sanitizeConfigText(raw);
  assert.equal(sanitized.includes("SH2topsecretvalue123456"), false);
  assert.equal(sanitized.includes("[REDACTED]"), true);

  const parsed = core.parseConfigText(raw, "Test Client");
  assert.equal(parsed.hostname, "FW-TEST");
  assert.equal(parsed.version, "7.2.4");
  assert.equal(parsed.ssl_vpn_enabled, true);
  assert.equal(parsed.wan_admin_exposed, true);

  const snippet = `#config-version=FGT60F-7.2.4-FW-build1396
set hostname "FW-SNIPPET"
set password ENC TopSecretDemo123456789`;
  assert.equal(core.parseConfigText(snippet, "Snippet").hostname, "FW-SNIPPET");
});

test("parses CSV and Cisco running-config accurately", () => {
  const csv = `client,hostname,vendor,model,version,ssl_vpn,wan_admin
Redwood CPA,ASA-RW,Cisco,ASA 5516-X,9.16(4),true,false`;
  const assets = core.parseFleetCsv(csv);
  assert.equal(assets.length, 1);
  assert.equal(assets[0].vendor, "cisco");
  assert.equal(assets[0].product, "cisco_asa");
  assert.equal(assets[0].ssl_vpn_enabled, true);

  const ciscoConf = `ASA Version 9.16(4)
hostname ASA-CLINIC
enable secret 5 $1$secret$hashvalue
webvpn
 enable outside
http 0.0.0.0 0.0.0.0 outside`;
  const cleanCisco = core.sanitizeConfigText(ciscoConf);
  assert.equal(cleanCisco.includes("$1$secret$hashvalue"), false);
  const parsedCisco = core.parseConfigText(ciscoConf, "Clinic");
  assert.equal(parsedCisco.hostname, "ASA-CLINIC");
  assert.equal(parsedCisco.ssl_vpn_enabled, true);
  assert.equal(parsedCisco.wan_admin_exposed, true);
});

test("evaluates fleet KEV hits, config mitigation, and safe upgrade targets", () => {
  const bundle = {
    generated_at: "2026-11-30T00:00:00Z",
    advisories: [
      {
        cve_id: "CVE-2024-21762",
        vendor: "fortinet",
        products: ["fortios"],
        title: "FortiOS SSL-VPN RCE",
        summary: "SSL-VPN RCE",
        severity: "CRITICAL",
        cvss_score: 9.8,
        is_kev: true,
        kev_due_date: "2024-02-16",
        advisory_url: "https://fortiguard.fortinet.com/psirt/FG-IR-24-015",
        nvd_url: "https://nvd.nist.gov/vuln/detail/CVE-2024-21762",
        exposure_surfaces: ["ssl-vpn"],
        affected_ranges: [{ product: "fortios", branch: "7.2", min_incl: "7.2.0", max_incl: "7.2.6" }],
        fixed_versions: [{ product: "fortios", branch: "7.2", version: "7.2.7" }],
      },
    ],
  };

  const res = core.evaluateFleet(
    [
      {
        client: "Northstar",
        hostname: "FW-1",
        vendor: "fortinet",
        product: "fortios",
        model: "FortiGate-60F",
        version: "7.2.4",
        ssl_vpn_enabled: true,
        wan_admin_exposed: false,
      },
      {
        client: "Northstar",
        hostname: "FW-2",
        vendor: "fortinet",
        product: "fortios",
        model: "FortiGate-60F",
        version: "7.2.7",
        ssl_vpn_enabled: false,
        wan_admin_exposed: false,
      },
    ],
    bundle
  );

  assert.equal(res.summary.critical_devices, 1);
  assert.equal(res.summary.passing_devices, 1);
  assert.equal(res.devices[0].matches[0].exposure_status, "EXPOSED");
  assert.equal(res.devices[0].upgrade.target_version, "7.2.7");
});
