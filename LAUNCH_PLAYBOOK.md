# Launch Notes (`fw-cve-check`)

Target: 10–12 small MSPs paying \$49/mo for hosted daily PSIRT/KEV webhook alerts & scheduled monthly client PDFs, using a free browser-only tool as proof of accuracy.

## 1. Deploy Static Tool (\$0)
- Push to a public GitHub repo (so engineers can inspect `web/vendor_core.js` directly).
- Enable `.github/workflows/sync-advisories.yml` (add `NVD_API_KEY` repo secret for fast daily refreshes).
- Serve `web/` via Cloudflare Pages or GitHub Pages.

## 2. Plain `r/msp` Post (No Sales Pitch)
> **Title:** Small client-side FortiOS / Cisco ASA/FTD firmware CVE + KEV checker (configs stripped locally in JS)
>
> Wrote a static page to stop checking FortiGuard PSIRT and CISA KEV against an Auvik export in Excel every month.
>
> - Paste a FortiGate `.conf`, Cisco running-config, or CSV—`ENC` blobs/passwords/PSKs are stripped in JS, nothing hits a server (`web/vendor_core.js` is readable on GitHub).
> - Matches cached FortiGuard CSAF, CISA KEV, and NVD 2.0 ranges (deterministic version compare, no AI).
> - Flags whether `ssl-vpn` or WAN `allowaccess` (`https`/`ssh`/`http`) is enabled in `.conf`, shows same-branch fix version, and links to Fortinet's Upgrade Path Tool when crossing trains.
> - Print-to-PDF table for cyber insurance questionnaires.
>
> Repo: [link] | Tool: [link]
> Happy to add other RMM CSV column aliases or vendors (SonicWall/Sophos) if anyone hits edge cases.

## 3. Paid Conversion (Only After Real Usage)
- If MSPs use it and ask for automated daily alerts / scheduled monthly PDFs instead of re-importing CSVs, point `export json / cli alerts` to a Stripe Payment Link (\$49/mo) backed by `patchproof/pro_server.py`.
