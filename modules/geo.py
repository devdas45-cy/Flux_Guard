"""
FluxGuard — GeoIP & ASN enrichment
Uses ip-api.com (free, 45 req/min) to resolve IP → country, city, ASN.
Results are cached in memory to avoid hammering the API.
"""

import logging
import threading
import time
from typing import Optional

import requests

logger = logging.getLogger("fluxguard.geo")

_cache:      dict[str, dict] = {}
_cache_lock = threading.Lock()
_CACHE_TTL  = 3600  # seconds — geo data rarely changes


def get_ip_geo(ip: str) -> dict:
    """
    Return geo/ASN info for an IP address.
    Fields: country, country_code, city, asn, asn_org, isp, lat, lon
    Returns an empty dict on failure.
    """
    # Skip private / loopback ranges
    if _is_private(ip):
        return {"country": "Private", "asn": "", "asn_org": "Private range", "city": ""}

    with _cache_lock:
        entry = _cache.get(ip)
        if entry and (time.time() - entry.get("_fetched_at", 0)) < _CACHE_TTL:
            return {k: v for k, v in entry.items() if not k.startswith("_")}

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "country,countryCode,city,as,isp,lat,lon,status,message"},
            timeout=5,
        )
        data = resp.json()

        if data.get("status") != "success":
            logger.debug("ip-api failed for %s: %s", ip, data.get("message", "unknown"))
            return {}

        # Parse ASN number from the "AS" field (e.g. "AS15169 Google LLC")
        raw_as  = data.get("as", "")
        parts   = raw_as.split(" ", 1)
        asn_num = parts[0] if parts else ""
        asn_org = parts[1] if len(parts) > 1 else data.get("isp", "")

        result = {
            "country":      data.get("country", ""),
            "country_code": data.get("countryCode", ""),
            "city":         data.get("city", ""),
            "asn":          asn_num,
            "asn_org":      asn_org,
            "isp":          data.get("isp", ""),
            "lat":          data.get("lat"),
            "lon":          data.get("lon"),
        }

        with _cache_lock:
            _cache[ip] = {**result, "_fetched_at": time.time()}

        return result

    except requests.RequestException as exc:
        logger.warning("GeoIP request failed for %s: %s", ip, exc)
        return {}


def bulk_geo(ips: list[str]) -> dict[str, dict]:
    """
    Batch geo-lookup (ip-api supports up to 100 IPs per POST request).
    Returns {ip: geo_dict}.
    """
    if not ips:
        return {}

    results: dict[str, dict] = {}
    to_fetch: list[str]       = []

    with _cache_lock:
        for ip in ips:
            entry = _cache.get(ip)
            if entry and (time.time() - entry.get("_fetched_at", 0)) < _CACHE_TTL:
                results[ip] = {k: v for k, v in entry.items() if not k.startswith("_")}
            elif not _is_private(ip):
                to_fetch.append(ip)
            else:
                results[ip] = {"country": "Private", "asn": "", "asn_org": "Private range"}

    for chunk_start in range(0, len(to_fetch), 100):
        chunk = to_fetch[chunk_start: chunk_start + 100]
        try:
            resp = requests.post(
                "http://ip-api.com/batch",
                json=[{"query": ip, "fields": "query,country,countryCode,city,as,isp,lat,lon,status"} for ip in chunk],
                timeout=10,
            )
            for item in resp.json():
                ip = item.get("query", "")
                if item.get("status") != "success":
                    continue
                raw_as  = item.get("as", "")
                parts   = raw_as.split(" ", 1)
                geo = {
                    "country":      item.get("country", ""),
                    "country_code": item.get("countryCode", ""),
                    "city":         item.get("city", ""),
                    "asn":          parts[0] if parts else "",
                    "asn_org":      parts[1] if len(parts) > 1 else item.get("isp", ""),
                }
                results[ip] = geo
                with _cache_lock:
                    _cache[ip] = {**geo, "_fetched_at": time.time()}
        except Exception as exc:
            logger.warning("Bulk GeoIP failed: %s", exc)

    return results


def _is_private(ip: str) -> bool:
    """Quick RFC-1918 / loopback check without importing ipaddress."""
    prefixes = ("10.", "192.168.", "127.", "::1", "fc", "fd")
    ip_lower = ip.lower()
    if any(ip_lower.startswith(p) for p in prefixes):
        return True
    if ip_lower.startswith("172."):
        try:
            second_octet = int(ip.split(".")[1])
            if 16 <= second_octet <= 31:
                return True
        except (IndexError, ValueError):
            pass
    return False
