"""
FluxGuard — FastAPI REST API
All endpoints consumed by the frontend dashboard.
Run with: uvicorn api:app --host 0.0.0.0 --port 8000 --reload
"""

import logging
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, BackgroundTasks, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from config import API_HOST, API_PORT, get_all_settings, save_settings
from modules.database import (
    init_db, add_domain, get_all_domains, get_domain_by_id, delete_domain,
    get_dns_history, get_latest_risk, get_risk_history, get_alerts,
    acknowledge_alert, get_dashboard_summary, get_recent_ips,
    get_ip_rotation_timeseries, get_top_domains_by_rotation,
    get_geo_distribution, get_all_recent_ips,
)
from modules.dns_engine import (
    start_domain, stop_domain, start_all, stop_all, get_engine_status,
)
from modules.intel import start_intel_thread, stop_intel_thread, vt_check_domain
from modules.feeds import start_feed_thread, stop_feed_thread, refresh_all_feeds
from modules.analyzer import analyze_domain
from modules.report_generator import generate_incident_pdf

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(os.path.dirname(__file__), "logs", "fluxguard.log")),
    ],
)
logger = logging.getLogger("fluxguard.api")


# ─── App lifecycle ─────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("FluxGuard starting up…")
    os.makedirs(os.path.join(os.path.dirname(__file__), "logs"), exist_ok=True)
    init_db()
    start_all()
    start_intel_thread()
    start_feed_thread(auto_add=False)
    yield
    logger.info("FluxGuard shutting down…")
    stop_all()
    stop_intel_thread()
    stop_feed_thread()


app = FastAPI(
    title       = "FluxGuard API",
    description = "Fast-Flux Detection & Threat Intelligence Platform",
    version     = "1.0.0",
    lifespan    = lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins  = ["*"],   # Restrict to your dashboard origin in production
    allow_methods  = ["*"],
    allow_headers  = ["*"],
)


# ─── Static Frontend Pages ─────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse, tags=["UI"])
def serve_dashboard():
    """Serve the main dashboard page."""
    path = os.path.join(os.path.dirname(__file__), "dashboard.html")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="dashboard.html not found")
    with open(path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


@app.get("/dashboard.html", response_class=HTMLResponse, tags=["UI"])
def serve_dashboard_html():
    """Serve the dashboard page at dashboard.html for navigation compatibility."""
    return serve_dashboard()


@app.get("/rotation_chart.html", response_class=HTMLResponse, tags=["UI"])
def serve_rotation_chart():
    """Serve the rotation chart page."""
    path = os.path.join(os.path.dirname(__file__), "rotation_chart.html")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="rotation_chart.html not found")
    with open(path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())


# ─── Request / Response models ─────────────────────────────────────────────────

class AddDomainRequest(BaseModel):
    domain:   str
    source:   str = "manual"      # manual | openphish | phishtank
    priority: str = "standard"    # standard | high | passive
    notes:    str = ""

class AcknowledgeAlertRequest(BaseModel):
    alert_id: int

class ManualAnalysisRequest(BaseModel):
    domain_id: int


# ─── Dashboard ─────────────────────────────────────────────────────────────────

@app.get("/api/dashboard", tags=["Dashboard"])
def get_dashboard():
    """Aggregate metrics for the main dashboard header cards."""
    summary = get_dashboard_summary()
    engine  = get_engine_status()
    return {**summary, **engine}


@app.get("/api/dashboard/geo", tags=["Dashboard"])
def get_dashboard_geo(hours: int = Query(2, le=24)):
    """Return country geographic distribution aggregated over last N hours."""
    return get_geo_distribution(hours=hours)


@app.get("/api/dashboard/recent-ips", tags=["Dashboard"])
def get_dashboard_recent_ips(hours: int = Query(1, le=24), limit: int = Query(20, le=100)):
    """Return recent IP resolutions across all domains in the last N hours."""
    return get_all_recent_ips(hours=hours, limit=limit)


# ─── Settings ──────────────────────────────────────────────────────────────────

@app.get("/api/settings", tags=["Settings"])
def get_settings():
    """Return all configurable parameters and detection thresholds."""
    return get_all_settings()


@app.post("/api/settings", tags=["Settings"])
def update_settings(req: dict):
    """Update configurable parameters in settings.json."""
    save_settings(req)
    return {"status": "success", "settings": get_all_settings()}


# ─── Domains ───────────────────────────────────────────────────────────────────

@app.get("/api/domains", tags=["Domains"])
def list_domains(enabled_only: bool = Query(True)):
    """Return all monitored domains with their latest risk scores."""
    domains = get_all_domains(enabled_only=enabled_only)
    result  = []
    for d in domains:
        risk = get_latest_risk(d["id"])
        result.append({**d, "latest_risk": risk})
    return result


@app.get("/api/domains/{domain_id}", tags=["Domains"])
def get_domain(domain_id: int):
    """Return a single domain with full detail: risk history + recent IPs."""
    d = get_domain_by_id(domain_id)
    if not d:
        raise HTTPException(status_code=404, detail="Domain not found")
    risk_history = get_risk_history(domain_id)
    recent_ips   = get_recent_ips(domain_id, hours=1)
    dns_history  = get_dns_history(domain_id, limit=50)
    latest_risk  = get_latest_risk(domain_id)
    return {
        **d,
        "latest_risk":  latest_risk,
        "risk_history": risk_history,
        "recent_ips":   recent_ips,
        "dns_history":  dns_history,
    }


@app.post("/api/domains", tags=["Domains"], status_code=201)
def create_domain(req: AddDomainRequest):
    """Add a new domain to the monitoring engine."""
    domain_id = add_domain(req.domain, req.source, req.priority, req.notes)
    if domain_id is None:
        raise HTTPException(status_code=409, detail="Domain already exists")
    start_domain(domain_id, req.domain, req.priority)
    logger.info("Added domain: %s (id=%d)", req.domain, domain_id)
    return {"domain_id": domain_id, "domain": req.domain, "status": "monitoring_started"}


@app.delete("/api/domains/{domain_id}", tags=["Domains"])
def remove_domain(domain_id: int):
    """Stop monitoring and delete a domain."""
    d = get_domain_by_id(domain_id)
    if not d:
        raise HTTPException(status_code=404, detail="Domain not found")
    stop_domain(domain_id)
    delete_domain(domain_id)
    return {"status": "deleted", "domain": d["domain"]}


@app.get("/api/domains/{domain_id}/report", tags=["Reports"])
def download_domain_report(domain_id: int):
    """Generate and download a PDF incident report for a domain."""
    d = get_domain_by_id(domain_id)
    if not d:
        raise HTTPException(status_code=404, detail="Domain not found")
    try:
        pdf_bytes = generate_incident_pdf(domain_id)
        filename = f"fluxguard_report_{d['domain'].replace('.', '_')}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename={filename}",
                "Cache-Control": "no-cache, no-store, must-revalidate"
            }
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF report: {exc}")


# ─── DNS records ───────────────────────────────────────────────────────────────

@app.get("/api/domains/{domain_id}/dns", tags=["DNS"])
def get_dns_records(domain_id: int, limit: int = Query(100, le=500)):
    """Return raw DNS resolution history for a domain."""
    d = get_domain_by_id(domain_id)
    if not d:
        raise HTTPException(status_code=404, detail="Domain not found")
    return get_dns_history(domain_id, limit=limit)


@app.get("/api/domains/{domain_id}/ips", tags=["DNS"])
def get_recent_ip_list(domain_id: int, hours: int = Query(1, le=24)):
    """Return distinct IPs seen in the last N hours for a domain."""
    return get_recent_ips(domain_id, hours=hours)


# ─── Risk & analysis ──────────────────────────────────────────────────────────

@app.get("/api/domains/{domain_id}/risk", tags=["Analysis"])
def get_risk(domain_id: int):
    """Return the latest risk score for a domain."""
    risk = get_latest_risk(domain_id)
    if not risk:
        raise HTTPException(status_code=404, detail="No risk data yet")
    return risk


@app.get("/api/domains/{domain_id}/risk/history", tags=["Analysis"])
def get_risk_trend(domain_id: int, limit: int = Query(48, le=200)):
    """Return historical risk scores (for charting trends)."""
    return get_risk_history(domain_id, limit=limit)


@app.post("/api/domains/{domain_id}/analyze", tags=["Analysis"])
def trigger_analysis(domain_id: int):
    """Manually trigger a risk analysis run for a domain."""
    d = get_domain_by_id(domain_id)
    if not d:
        raise HTTPException(status_code=404, detail="Domain not found")
    result = analyze_domain(domain_id, d["domain"])
    return result


# ─── Alerts ────────────────────────────────────────────────────────────────────

@app.get("/api/alerts", tags=["Alerts"])
def list_alerts(
    limit:               int  = Query(50, le=200),
    unacknowledged_only: bool = Query(False),
):
    """Return recent alerts, optionally filtered to unacknowledged only."""
    return get_alerts(limit=limit, unacknowledged_only=unacknowledged_only)


@app.post("/api/alerts/acknowledge", tags=["Alerts"])
def ack_alert(req: AcknowledgeAlertRequest):
    """Mark an alert as acknowledged."""
    acknowledge_alert(req.alert_id)
    return {"status": "acknowledged", "alert_id": req.alert_id}


# ─── Threat intelligence ───────────────────────────────────────────────────────

@app.get("/api/intel/domain/{domain}", tags=["Threat Intel"])
def check_domain_vt(domain: str):
    """Run an on-demand VirusTotal check against a domain name."""
    result = vt_check_domain(domain)
    if not result:
        return {"message": "No VT data (check API key or rate limits)"}
    return result


# ─── Feeds ─────────────────────────────────────────────────────────────────────

@app.post("/api/feeds/refresh", tags=["Feeds"])
def trigger_feed_refresh(background_tasks: BackgroundTasks):
    """Manually trigger a phishing feed refresh (runs in background)."""
    background_tasks.add_task(refresh_all_feeds, auto_add=True)
    return {"status": "feed_refresh_queued"}


@app.get("/api/domains/{domain_id}/rotation", tags=["Charts"])
def get_rotation_timeseries(
    domain_id:      int,
    hours:          int = Query(24, le=168),
    bucket_minutes: int = Query(30,  le=120),
):
    """
    Time-bucketed unique IP counts for a domain — powers the DNS rotation chart.
    hours: how far back to look (default 24h, max 7 days)
    bucket_minutes: time bucket size (default 30 min)
    """
    d = get_domain_by_id(domain_id)
    if not d:
        raise HTTPException(status_code=404, detail="Domain not found")
    return {
        "domain":   d["domain"],
        "domain_id": domain_id,
        "hours":    hours,
        "bucket_minutes": bucket_minutes,
        "series":   get_ip_rotation_timeseries(domain_id, hours, bucket_minutes),
    }


@app.get("/api/charts/top-rotating", tags=["Charts"])
def get_top_rotating(limit: int = Query(10, le=30)):
    """Return top domains sorted by IP rotation rate — for the chart overview page."""
    return get_top_domains_by_rotation(limit)


# ─── Engine status ─────────────────────────────────────────────────────────────

@app.get("/api/engine/status", tags=["Engine"])
def engine_status():
    """Return DNS monitoring engine thread status."""
    return get_engine_status()


# ─── Health check ──────────────────────────────────────────────────────────────

@app.get("/health", tags=["System"])
def health():
    return {"status": "ok", "service": "FluxGuard"}


# ─── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api:app", host=API_HOST, port=API_PORT, reload=True, log_level="info")
