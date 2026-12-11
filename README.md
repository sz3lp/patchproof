# fw-cve-check (PatchProof)

Browser-local Fortinet FortiOS & Cisco ASA/FTD/IOS-XE firmware CVE, config exposure, and KEV checker, plus a Python CLI/FastAPI watcher for scheduled Slack/Teams alerts.

**Live app:** [sz3lp.github.io/patchproof](https://sz3lp.github.io/patchproof)

- **Client-side web tool (`web/`):** Parses `.conf` / running-config backups and CSV exports in JS, strips `ENC` blobs/passwords/PSKs locally, matches against cached CISA KEV, FortiGuard CSAF, and NVD 2.0 ranges (`web/data/advisories.json`), and formats printable PDF summaries.
- **Feed sync (`patchproof/feeds.py`):** Pulls live CISA KEV, FortiGuard PSIRT RSS + CSAF JSON, and NVD 2.0 CPE ranges into `web/data/advisories.json` (scheduled daily in `.github/workflows/sync-advisories.yml`).
- **Watcher CLI & API (`patchproof/cli.py`, `patchproof/pro_server.py`):** Stores version-only fleet watchlists (no raw configs/secrets), emits webhook diffs on newly published CVEs, and renders HTML/PDF compliance reports.

## Sample audit report

Example output generated from the included sample fleet:

![PatchProof sample firmware and KEV audit report](assets/sample-report.png)

[Open the sample report as HTML](samples/sample-report.html).

```bash
python -m patchproof.cli sync --min-year 2022
python -m pytest -v
node --test tests/test_js_engine.mjs
python -m http.server 8765 -d web
```

### Automated Feed Sync (GitHub Actions)
A pre-configured daily sync workflow is in `workflows/sync-advisories.yml`. It runs daily at 06:15 UTC, queries FortiGuard CSAF, CISA KEV, and NVD 2.0 (using your repository secret `NVD_API_KEY`), and commits freshly published advisories into `web/data/advisories.json`.
To activate it on GitHub:
1. In your GitHub repository, click **Add file** -> **Create new file**.
2. Name the file `.github/workflows/sync-advisories.yml` and paste the contents of `workflows/sync-advisories.yml`.
3. Commit the file. With your `NVD_API_KEY` already added in repository secrets, the daily updater will run automatically.
