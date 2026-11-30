"""FastAPI service for PatchProof Pro tier: fleet watchlist monitoring, webhooks, and audit reports."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .alerting import diff_fleet_findings, render_insurance_report_html, send_webhook_alert
from .matcher import evaluate_fleet


DEFAULT_BUNDLE = Path(__file__).resolve().parent.parent / "web" / "data" / "advisories.json"
DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "pro"


class WatchlistAsset(BaseModel):
    client: str = "Default Client"
    hostname: str
    vendor: str
    product: str
    model: str = ""
    version: str
    ssl_vpn_enabled: Optional[bool] = None
    wan_admin_exposed: Optional[bool] = None


class WatchlistUpsert(BaseModel):
    msp_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    msp_name: str = "MSP Partner"
    webhook_url: Optional[str] = None
    assets: list[WatchlistAsset]


def create_app(bundle_path: Path = DEFAULT_BUNDLE, data_dir: Path = DEFAULT_DATA_DIR) -> FastAPI:
    app = FastAPI(title="PatchProof Pro Monitoring API", version="0.1.0")
    data_dir.mkdir(parents=True, exist_ok=True)

    def _load_bundle() -> dict[str, Any]:
        if not bundle_path.exists():
            raise HTTPException(status_code=503, detail="Advisory bundle not initialized.")
        return json.loads(bundle_path.read_text(encoding="utf-8"))

    def _msp_file(msp_id: str) -> Path:
        return data_dir / f"{msp_id}.json"

    @app.get("/health")
    def health() -> dict[str, Any]:
        bundle_exists = bundle_path.exists()
        counts = {}
        if bundle_exists:
            counts = json.loads(bundle_path.read_text(encoding="utf-8")).get("counts", {})
        return {"status": "ok", "bundle_ready": bundle_exists, "counts": counts}

    @app.post("/api/pro/watchlists")
    def save_watchlist(payload: WatchlistUpsert) -> dict[str, Any]:
        """Store sanitized version-only fleet watchlist (never stores credentials or raw configs)."""
        bundle = _load_bundle()
        assets = [a.model_dump() for a in payload.assets]
        eval_res = evaluate_fleet(assets, bundle)
        _, snapshot = diff_fleet_findings({}, eval_res)

        record = {
            "msp_id": payload.msp_id,
            "msp_name": payload.msp_name,
            "webhook_url": payload.webhook_url,
            "assets": assets,
            "last_snapshot": snapshot,
        }
        _msp_file(payload.msp_id).write_text(json.dumps(record, indent=2), encoding="utf-8")
        return {
            "msp_id": payload.msp_id,
            "saved_devices": len(assets),
            "summary": eval_res["summary"],
        }

    @app.post("/api/pro/watchlists/{msp_id}/check")
    def check_watchlist(msp_id: str, notify: bool = False) -> dict[str, Any]:
        f = _msp_file(msp_id)
        if not f.exists():
            raise HTTPException(status_code=404, detail="MSP watchlist not found.")
        record = json.loads(f.read_text(encoding="utf-8"))
        bundle = _load_bundle()

        eval_res = evaluate_fleet(record["assets"], bundle)
        alerts, new_snap = diff_fleet_findings(record.get("last_snapshot", {}), eval_res)
        record["last_snapshot"] = new_snap
        f.write_text(json.dumps(record, indent=2), encoding="utf-8")

        webhook_status = None
        if notify and alerts and record.get("webhook_url"):
            webhook_status = send_webhook_alert(
                record["webhook_url"],
                alerts,
                msp_name=record.get("msp_name", "PatchProof"),
            )

        return {
            "msp_id": msp_id,
            "summary": eval_res["summary"],
            "new_alert_devices": len(alerts),
            "alerts": alerts,
            "webhook_status": webhook_status,
        }

    @app.get("/api/pro/watchlists/{msp_id}/report", response_class=HTMLResponse)
    def export_report(msp_id: str, client: Optional[str] = Query(default=None)) -> str:
        f = _msp_file(msp_id)
        if not f.exists():
            raise HTTPException(status_code=404, detail="MSP watchlist not found.")
        record = json.loads(f.read_text(encoding="utf-8"))
        bundle = _load_bundle()
        eval_res = evaluate_fleet(record["assets"], bundle)
        return render_insurance_report_html(
            eval_res,
            msp_name=record.get("msp_name", "PatchProof Audit"),
            client_filter=client,
        )

    return app


app = create_app()
