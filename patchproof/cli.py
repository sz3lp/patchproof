"""CLI entrypoint for syncing official feeds, checking local fleets, and running Pro alerts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .alerting import render_insurance_report_html, run_watchlist_check
from .config_parser import parse_config_text, parse_fleet_csv
from .feeds import sync_all_advisories
from .matcher import evaluate_fleet


DEFAULT_BUNDLE = Path(__file__).resolve().parent.parent / "web" / "data" / "advisories.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="patchproof", description="Deterministic firewall CVE & audit CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sync = sub.add_parser("sync", help="Sync CISA KEV, FortiGuard PSIRT CSAF, and NVD 2.0 feeds")
    p_sync.add_argument("-o", "--output", type=Path, default=DEFAULT_BUNDLE)
    p_sync.add_argument("--min-year", type=int, default=2022)
    p_sync.add_argument("--skip-nvd", action="store_true")
    p_sync.add_argument("--nvd-key", type=str, default=None, help="NVD API key (or set NVD_API_KEY env var)")

    p_scan = sub.add_parser("scan", help="Evaluate a CSV inventory or firewall .conf file")
    p_scan.add_argument("input_file", type=Path)
    p_scan.add_argument("-b", "--bundle", type=Path, default=DEFAULT_BUNDLE)
    p_scan.add_argument("--client", default="Default Client")
    p_scan.add_argument("--html-out", type=Path, default=None)

    p_watch = sub.add_parser("watch", help="Run Pro watchlist diff & optional webhook alert")
    p_watch.add_argument("--watchlist", type=Path, required=True)
    p_watch.add_argument("--state", type=Path, required=True)
    p_watch.add_argument("-b", "--bundle", type=Path, default=DEFAULT_BUNDLE)
    p_watch.add_argument("--webhook", default=None)
    p_watch.add_argument("--msp-name", default="PatchProof")

    args = parser.parse_args(argv)

    if args.command == "sync":
        bundle = sync_all_advisories(
            output_path=args.output,
            min_year=args.min_year,
            skip_nvd=args.skip_nvd,
            api_key=args.nvd_key,
        )
        print(json.dumps(bundle["counts"], indent=2))
        return 0

    if args.command == "scan":
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
        text = args.input_file.read_text(encoding="utf-8", errors="ignore")
        if args.input_file.suffix.lower() == ".csv":
            assets = parse_fleet_csv(text)
        else:
            assets = [parse_config_text(text, client=args.client)]
        res = evaluate_fleet(assets, bundle)
        if args.html_out:
            args.html_out.write_text(render_insurance_report_html(res), encoding="utf-8")
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "watch":
        out = run_watchlist_check(
            watchlist_path=args.watchlist,
            bundle_path=args.bundle,
            state_path=args.state,
            webhook_url=args.webhook,
            msp_name=args.msp_name,
        )
        print(json.dumps(out, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
