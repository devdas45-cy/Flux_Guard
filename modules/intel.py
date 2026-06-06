"""
FluxGuard — Threat Intelligence Module
Integrates VirusTotal and AbuseIPDB to enrich IP and domain reputation.
Runs as a background thread, enriching IPs that haven't been checked recently.
"""

import logging
import threading
import time

import requests

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from config import VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY
from modules.database import (
    get_all_domains, get_recent_ips, upsert_ip_reputation, get_ip_reputation,
)

logger = logging.getLogger("fluxguard.intel")

_ENRICH_INTERVAL  = 300  # re-check IPs every 5 minutes
_IP_RECHECK_HOURS = 24   # don't re-query intel APIs for the same IP within 24 h

_stop_event = threading.Event()
_last_vt_call_time = 0.0
_vt_call_lock = threading.Lock()


# ─── VirusTotal ───────────────────────────────────────────────────────────────

def vt_check_ip(ip: str) -> dict:
    """
    Query VirusTotal for an IP address.
    Returns {detections, total, malicious_vendors}.
    Free API: 4 requests/min.
    """
    global _last_vt_call_time
    if VIRUSTOTAL_API_KEY == "YOUR_VT_API_KEY_HERE" or not VIRUSTOTAL_API_KEY:
        logger.debug("VirusTotal API key not configured — skipping %s", ip)
        return {}

    with _vt_call_lock:
        elapsed = time.time() - _last_vt_call_time
        if elapsed < 15.0:
            time.sleep(15.0 - elapsed)
        _last_vt_call_time = time.time()

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            detections = stats.get("malicious", 0) + stats.get("suspicious", 0)
            total      = sum(stats.values())
            vendors    = []
            analyses   = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_results", {})
            )
            for engine, result in analyses.items():
                if result.get("category") in ("malicious", "suspicious"):
                    vendors.append(engine)

            logger.debug("VT %s — %d/%d detections", ip, detections, total)
            return {"detections": detections, "total": total, "vendors": vendors}

        elif resp.status_code == 429:
            logger.warning("VirusTotal rate limit hit — sleeping 60s")
            time.sleep(60)
        else:
            logger.debug("VT returned %d for %s", resp.status_code, ip)
    except requests.RequestException as exc:
        logger.warning("VT request failed for %s: %s", ip, exc)

    return {}


def vt_check_domain(domain: str) -> dict:
    """
    Query VirusTotal for a domain name.
    Returns {detections, total, categories}.
    """
    global _last_vt_call_time
    if VIRUSTOTAL_API_KEY == "YOUR_VT_API_KEY_HERE" or not VIRUSTOTAL_API_KEY:
        return {}

    with _vt_call_lock:
        elapsed = time.time() - _last_vt_call_time
        if elapsed < 15.0:
            time.sleep(15.0 - elapsed)
        _last_vt_call_time = time.time()

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            attrs      = resp.json().get("data", {}).get("attributes", {})
            stats      = attrs.get("last_analysis_stats", {})
            detections = stats.get("malicious", 0) + stats.get("suspicious", 0)
            total      = sum(stats.values())
            cats       = attrs.get("categories", {})
            return {"detections": detections, "total": total, "categories": cats}
        elif resp.status_code == 429:
            time.sleep(60)
    except requests.RequestException as exc:
        logger.warning("VT domain check failed for %s: %s", domain, exc)

    return {}


# ─── AbuseIPDB ────────────────────────────────────────────────────────────────

def abuseipdb_check_ip(ip: str) -> dict:
    """
    Query AbuseIPDB for an IP address.
    Returns {abuse_score, total_reports, country_code, domain}.
    Free API: 1,000 requests/day.
    """
    if ABUSEIPDB_API_KEY == "YOUR_ABUSEIPDB_KEY_HERE":
        logger.debug("AbuseIPDB API key not configured — skipping %s", ip)
        return {}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params  = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            score = data.get("abuseConfidenceScore", 0)
            logger.debug("AbuseIPDB %s — confidence score %d%%", ip, score)
            return {
                "abuse_score":   score,
                "total_reports": data.get("totalReports", 0),
                "country_code":  data.get("countryCode", ""),
                "domain":        data.get("domain", ""),
                "isp":           data.get("isp", ""),
            }
        elif resp.status_code == 429:
            logger.warning("AbuseIPDB rate limit hit")
    except requests.RequestException as exc:
        logger.warning("AbuseIPDB request failed for %s: %s", ip, exc)

    return {}


# ─── Enrichment worker ────────────────────────────────────────────────────────

def _needs_enrichment(ip: str) -> bool:
    """Return True if this IP hasn't been checked in _IP_RECHECK_HOURS."""
    rep = get_ip_reputation(ip)
    if not rep or not rep.get("last_checked"):
        return True
    from datetime import datetime, timedelta
    try:
        last = datetime.fromisoformat(rep["last_checked"])
        return (datetime.utcnow() - last).total_seconds() > _IP_RECHECK_HOURS * 3600
    except ValueError:
        return True


def _enrich_ip(ip: str):
    """Run both VT and AbuseIPDB checks for a single IP and persist results."""
    vt   = vt_check_ip(ip)
    time.sleep(0.5)  # Respect free-tier rate limits
    abuse = abuseipdb_check_ip(ip)
    time.sleep(0.5)

    upsert_ip_reputation(
        ip          = ip,
        abuse_score = abuse.get("abuse_score", 0),
        vt_det      = vt.get("detections", 0),
        vt_total    = vt.get("total", 0),
        country     = abuse.get("country_code", ""),
        asn_org     = abuse.get("isp", ""),
    )


def _intel_loop():
    """Background thread: enrich IPs observed in the last hour across all domains."""
    logger.info("Threat intelligence enrichment thread started")

    while not _stop_event.is_set():
        try:
            domains = get_all_domains(enabled_only=True)
            enriched = set()

            for d in domains:
                recent = get_recent_ips(d["id"], hours=2)
                for rec in recent:
                    ip = rec["ip_address"]
                    if ip not in enriched and _needs_enrichment(ip):
                        logger.debug("Enriching IP %s for domain %s", ip, d["domain"])
                        _enrich_ip(ip)
                        enriched.add(ip)

                if _stop_event.is_set():
                    break

        except Exception as exc:
            logger.error("Intel loop error: %s", exc, exc_info=True)

        # Sleep between full enrichment passes
        for _ in range(_ENRICH_INTERVAL):
            if _stop_event.is_set():
                break
            time.sleep(1)

    logger.info("Threat intelligence thread stopped")


# ─── Public lifecycle ──────────────────────────────────────────────────────────

_intel_thread: threading.Thread | None = None


def start_intel_thread():
    global _intel_thread
    _stop_event.clear()
    _intel_thread = threading.Thread(
        target=_intel_loop,
        daemon=True,
        name="intel-enrichment",
    )
    _intel_thread.start()


def stop_intel_thread():
    _stop_event.set()
