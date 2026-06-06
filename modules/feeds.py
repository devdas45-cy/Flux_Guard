"""
FluxGuard — Phishing Feed Importer
Pulls domain lists from OpenPhish and PhishTank, stores them in the
feed_domains table, and optionally auto-adds high-confidence domains
to the monitoring engine.
"""

import csv
import io
import logging
import threading
import time
from urllib.parse import urlparse

import requests

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from config import OPENPHISH_FEED_URL, PHISHTANK_FEED_URL, FEED_REFRESH_HOURS
from modules.database import bulk_insert_feed_domains, add_domain

logger = logging.getLogger("fluxguard.feeds")

_stop_event   = threading.Event()
_feed_thread: threading.Thread | None = None


# ─── Feed parsers ─────────────────────────────────────────────────────────────

def _extract_domain(url: str) -> str:
    """Pull the bare hostname from a URL string."""
    try:
        parsed = urlparse(url.strip())
        host   = parsed.netloc or parsed.path
        # Strip www. prefix
        return host.removeprefix("www.").lower().split(":")[0]
    except Exception:
        return ""


def fetch_openphish() -> list[tuple[str, str, str]]:
    """
    Fetch OpenPhish feed (plain text, one URL per line).
    Returns list of (domain, 'openphish', original_url).
    """
    logger.info("Fetching OpenPhish feed…")
    entries = []
    try:
        resp = requests.get(OPENPHISH_FEED_URL, timeout=20, headers={"User-Agent": "FluxGuard/1.0"})
        resp.raise_for_status()
        for line in resp.text.splitlines():
            url = line.strip()
            if not url or not url.startswith("http"):
                continue
            domain = _extract_domain(url)
            if domain:
                entries.append((domain, "openphish", url))
        logger.info("OpenPhish: %d URLs fetched (%d unique domains)", len(entries), len({e[0] for e in entries}))
    except requests.RequestException as exc:
        logger.warning("OpenPhish fetch failed: %s", exc)
    return entries


def fetch_phishtank() -> list[tuple[str, str, str]]:
    """
    Fetch PhishTank CSV feed (requires free account; defaults to online-valid.csv).
    Returns list of (domain, 'phishtank', original_url).
    """
    logger.info("Fetching PhishTank feed…")
    entries = []
    try:
        resp = requests.get(
            PHISHTANK_FEED_URL,
            timeout=30,
            headers={"User-Agent": "phishtank/FluxGuard"},
        )
        resp.raise_for_status()

        reader = csv.DictReader(io.StringIO(resp.text))
        for row in reader:
            url = row.get("url", "").strip()
            if not url:
                continue
            domain = _extract_domain(url)
            if domain:
                entries.append((domain, "phishtank", url))

        logger.info("PhishTank: %d URLs (%d unique domains)", len(entries), len({e[0] for e in entries}))
    except requests.RequestException as exc:
        logger.warning("PhishTank fetch failed (check your API key/access): %s", exc)
    except csv.Error as exc:
        logger.warning("PhishTank CSV parse error: %s", exc)

    return entries


# ─── Feed refresh logic ───────────────────────────────────────────────────────

def refresh_all_feeds(auto_add: bool = True) -> dict:
    """
    Pull both feeds and persist to DB.
    If auto_add=True, new domains are automatically added to the monitoring engine.
    Returns a summary dict.
    """
    openphish_entries = fetch_openphish()
    phishtank_entries = fetch_phishtank()

    all_entries = openphish_entries + phishtank_entries

    if all_entries:
        try:
            bulk_insert_feed_domains(all_entries)
        except Exception as exc:
            # Ignore duplicate-key errors on re-import
            logger.debug("Feed insert (some duplicates expected): %s", exc)

    added_count = 0
    if auto_add:
        seen_domains = set()
        for domain, source, _ in all_entries:
            if domain and domain not in seen_domains:
                seen_domains.add(domain)
                domain_id = add_domain(domain, source=source, priority="standard",
                                    notes=f"Auto-imported from {source}")
                if domain_id:
                    # Dynamically start monitoring without restarting the engine
                    try:
                        from modules.dns_engine import start_domain
                        start_domain(domain_id, domain, "standard")
                        added_count += 1
                    except Exception as exc:
                        logger.warning("Could not start monitor for %s: %s", domain, exc)

    summary = {
        "openphish_count": len(openphish_entries),
        "phishtank_count": len(phishtank_entries),
        "total_entries":   len(all_entries),
        "new_domains_added": added_count,
    }
    logger.info("Feed refresh complete: %s", summary)
    return summary


# ─── Background refresh thread ────────────────────────────────────────────────

def _feed_loop(auto_add: bool):
    interval_secs = FEED_REFRESH_HOURS * 3600
    logger.info("Feed refresh thread started (interval: %dh)", FEED_REFRESH_HOURS)

    while not _stop_event.is_set():
        try:
            refresh_all_feeds(auto_add=auto_add)
        except Exception as exc:
            logger.error("Feed loop error: %s", exc, exc_info=True)

        for _ in range(interval_secs):
            if _stop_event.is_set():
                break
            time.sleep(1)

    logger.info("Feed refresh thread stopped")


def start_feed_thread(auto_add: bool = True):
    global _feed_thread
    _stop_event.clear()
    _feed_thread = threading.Thread(
        target=_feed_loop,
        args=(auto_add,),
        daemon=True,
        name="feed-importer",
    )
    _feed_thread.start()


def stop_feed_thread():
    _stop_event.set()
