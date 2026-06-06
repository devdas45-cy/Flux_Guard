"""
FluxGuard — Threat Analysis Engine
Consumes stored DNS records for a domain, detects Fast-Flux patterns,
computes a 0-100 risk score, and generates alerts.
"""

import logging
from datetime import datetime

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from config import (
    FLUX_TTL_THRESHOLD, FLUX_IP_ROTATION_THRESHOLD, FLUX_GEO_COUNTRY_THRESHOLD,
    FLUX_WINDOW_HOURS,
    SCORE_WEIGHT_TTL_LOW, SCORE_WEIGHT_TTL_VERY_LOW, SCORE_WEIGHT_IP_ROTATION,
    SCORE_WEIGHT_GEO_SPREAD, SCORE_WEIGHT_VT_HIT, SCORE_WEIGHT_ABUSEIPDB_HIT,
    SCORE_WEIGHT_FEED_MATCH,
    ALERT_SCORE_CRITICAL, ALERT_SCORE_HIGH, ALERT_SCORE_MEDIUM,
)
from modules.database import (
    get_recent_ips, get_latest_risk, insert_risk_score, insert_alert,
    is_domain_in_feed, get_ip_reputation,
)

logger = logging.getLogger("fluxguard.analyzer")


# ─── Severity mapper ───────────────────────────────────────────────────────────

def score_to_severity(score: int) -> str:
    if score >= ALERT_SCORE_CRITICAL:
        return "critical"
    if score >= ALERT_SCORE_HIGH:
        return "high"
    if score >= ALERT_SCORE_MEDIUM:
        return "medium"
    return "low"


# ─── Core analysis ────────────────────────────────────────────────────────────

def analyze_domain(domain_id: int, domain: str) -> dict:
    """
    Run all detection checks for a domain and persist a risk_score row.
    Returns the computed score dict.
    """
    recent_ips = get_recent_ips(domain_id, hours=FLUX_WINDOW_HOURS)

    if not recent_ips:
        logger.debug("No recent DNS records for %s — skipping analysis", domain)
        return {}

    # ── 1. TTL analysis ──────────────────────────────────────────────────────
    ttl_values = [r["ttl"] for r in recent_ips if r["ttl"] is not None]
    avg_ttl    = int(sum(ttl_values) / len(ttl_values)) if ttl_values else 9999
    min_ttl    = min(ttl_values) if ttl_values else 9999

    # ── 2. IP rotation analysis ───────────────────────────────────────────────
    unique_ips  = [r["ip_address"] for r in recent_ips]
    unique_ip_count = len(set(unique_ips))

    # ── 3. Geographic spread ──────────────────────────────────────────────────
    countries = {r["country"] for r in recent_ips if r.get("country")}
    country_count = len(countries)

    # ── 4. Reputation data (from cached ip_reputation table) ─────────────────
    max_vt_det   = 0
    max_vt_total = 0
    max_abuse    = 0
    for ip in set(unique_ips):
        rep = get_ip_reputation(ip)
        if rep:
            if rep["vt_detections"] > max_vt_det:
                max_vt_det   = rep["vt_detections"]
                max_vt_total = rep["vt_total"]
            if rep["abuseipdb_score"] > max_abuse:
                max_abuse = rep["abuseipdb_score"]

    # ── 5. Feed match ─────────────────────────────────────────────────────────
    feed_matched = is_domain_in_feed(domain)

    # ── 6. Score computation ──────────────────────────────────────────────────
    score = 0

    if avg_ttl <= FLUX_TTL_THRESHOLD:
        score += SCORE_WEIGHT_TTL_LOW
    if min_ttl < 60:
        score += SCORE_WEIGHT_TTL_VERY_LOW

    if unique_ip_count >= FLUX_IP_ROTATION_THRESHOLD:
        # Scale linearly up to 3× the threshold
        ratio  = min(unique_ip_count / FLUX_IP_ROTATION_THRESHOLD, 3.0)
        score += int(SCORE_WEIGHT_IP_ROTATION * ratio / 3 * 3)  # full weight at 3×

    if country_count >= FLUX_GEO_COUNTRY_THRESHOLD:
        score += SCORE_WEIGHT_GEO_SPREAD

    if max_vt_det > 0:
        # Scale: max weight at ≥ 20 engines flagged
        ratio  = min(max_vt_det / 20.0, 1.0)
        score += int(SCORE_WEIGHT_VT_HIT * ratio)

    if max_abuse > 50:
        ratio  = min((max_abuse - 50) / 50.0, 1.0)
        score += int(SCORE_WEIGHT_ABUSEIPDB_HIT * ratio)

    if feed_matched:
        score += SCORE_WEIGHT_FEED_MATCH

    score    = min(score, 100)
    severity = score_to_severity(score)

    # ── 7. Fast-Flux determination ────────────────────────────────────────────
    is_flux = (
        unique_ip_count >= FLUX_IP_ROTATION_THRESHOLD
        and avg_ttl <= FLUX_TTL_THRESHOLD
        and country_count >= FLUX_GEO_COUNTRY_THRESHOLD
    )

    # ── 8. Persist risk score ─────────────────────────────────────────────────
    prev = get_latest_risk(domain_id)
    insert_risk_score(
        domain_id     = domain_id,
        score         = score,
        severity      = severity,
        unique_ips    = unique_ip_count,
        avg_ttl       = avg_ttl,
        country_count = country_count,
        vt_det        = max_vt_det,
        vt_total      = max_vt_total,
        abuse_score   = max_abuse,
        feed_matched  = feed_matched,
        is_flux       = is_flux,
    )

    result = {
        "domain":        domain,
        "score":         score,
        "severity":      severity,
        "unique_ips_1h": unique_ip_count,
        "avg_ttl":       avg_ttl,
        "country_count": country_count,
        "is_fast_flux":  is_flux,
        "vt_detections": max_vt_det,
        "abuse_score":   max_abuse,
        "feed_matched":  feed_matched,
    }

    # ── 9. Generate alerts on escalation ─────────────────────────────────────
    _maybe_alert(domain_id, domain, result, prev)

    logger.info(
        "%s — score=%d (%s) | IPs=%d | avgTTL=%ds | countries=%d | flux=%s",
        domain, score, severity, unique_ip_count, avg_ttl, country_count, is_flux,
    )
    return result


# ─── Alert generation ─────────────────────────────────────────────────────────

def _maybe_alert(domain_id: int, domain: str, result: dict, prev: dict | None):
    """Only emit an alert if the score is worse than the previous snapshot."""
    prev_score = prev["score"] if prev else 0

    score    = result["score"]
    severity = result["severity"]

    # Don't spam identical alerts; only alert on score increase that crosses a threshold
    new_level = score_to_severity(score)
    old_level = score_to_severity(prev_score)

    severity_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}

    if severity_rank[new_level] <= severity_rank[old_level] and prev:
        return

    if result["is_fast_flux"]:
        insert_alert(
            domain_id  = domain_id,
            severity   = severity,
            alert_type = "flux_detected",
            message    = (
                f"{domain} exhibits confirmed Fast-Flux behaviour: "
                f"{result['unique_ips_1h']} unique IPs/hr, "
                f"avg TTL {result['avg_ttl']}s, "
                f"{result['country_count']} countries."
            ),
        )

    elif result["unique_ips_1h"] >= FLUX_IP_ROTATION_THRESHOLD:
        insert_alert(
            domain_id  = domain_id,
            severity   = severity,
            alert_type = "high_rotation",
            message    = (
                f"{domain}: {result['unique_ips_1h']} unique IPs observed in 1 hour "
                f"(threshold: {FLUX_IP_ROTATION_THRESHOLD})."
            ),
        )

    if result["country_count"] >= FLUX_GEO_COUNTRY_THRESHOLD:
        insert_alert(
            domain_id  = domain_id,
            severity   = "high" if severity == "low" else severity,
            alert_type = "geo_spread",
            message    = (
                f"{domain}: IPs span {result['country_count']} countries — "
                "possible distributed botnet hosting."
            ),
        )

    if result["vt_detections"] > 0:
        insert_alert(
            domain_id  = domain_id,
            severity   = severity,
            alert_type = "vt_hit",
            message    = (
                f"{domain}: VirusTotal — {result['vt_detections']} engines flagged "
                f"associated IP(s)."
            ),
        )

    if result["feed_matched"]:
        insert_alert(
            domain_id  = domain_id,
            severity   = "high",
            alert_type = "feed_match",
            message    = f"{domain} matched an active phishing feed entry.",
        )
