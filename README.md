# fw-cve-check (PatchProof)

Browser-local Fortinet FortiOS & Cisco ASA/FTD/IOS-XE firmware CVE, config exposure, and KEV checker, plus a Python CLI/FastAPI watcher for scheduled Slack/Teams alerts.

- **Client-side web tool (`web/`):** Parses `.conf` / running-config backups and CSV exports in JS, strips `ENC` blobs/passwords/PSKs locally, matches against cached CISA KEV, FortiGuard CSAF, and NVD 2.0 ranges (`web/data/advisories.json`), and formats printable PDF summaries.
- **Feed sync (`patchproof/feeds.py`):** Pulls live CISA KEV, FortiGuard PSIRT RSS + CSAF JSON, and NVD 2.0 CPE ranges into `web/data/advisories.json` (scheduled daily in `.github/workflows/sync-advisories.yml`).
- **Watcher CLI & API (`patchproof/cli.py`, `patchproof/pro_server.py`):** Stores version-only fleet watchlists (no raw configs/secrets), emits webhook diffs on newly published CVEs, and renders HTML/PDF compliance reports.

```bash
python -m patchproof.cli sync --min-year 2022
python -m pytest -v
node --test tests/test_js_engine.mjs
python -m http.server 8765 -d web
```
