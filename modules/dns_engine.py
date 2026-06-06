"""
FluxGuard — DNS Monitoring Engine
Uses a task queue and fixed thread pool scheduler to monitor domains,
incorporating bulk GeoIP lookup queries.
"""

import logging
import threading
import time
import queue
from datetime import datetime

import dns.resolver
import dns.exception

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from config import (
    DNS_RESOLVERS, DNS_QUERY_TIMEOUT,
    MONITOR_INTERVAL_DEFAULT, MONITOR_INTERVAL_HIGH, MONITOR_INTERVAL_PASSIVE,
)
from modules.database import (
    get_all_domains, insert_dns_record, set_domain_last_checked,
)
from modules.geo import get_ip_geo, bulk_geo

logger = logging.getLogger("fluxguard.dns")

PRIORITY_INTERVALS = {
    "high":     MONITOR_INTERVAL_HIGH,
    "standard": MONITOR_INTERVAL_DEFAULT,
    "passive":  MONITOR_INTERVAL_PASSIVE,
}

# Task Queue and Scheduler states
_task_queue: queue.Queue = queue.Queue()
_queued_or_running_ids: set[int] = set()
_engine_lock = threading.Lock()

_worker_threads: list[threading.Thread] = []
_scheduler_thread: threading.Thread | None = None
_stop_event = threading.Event()


# ─── Low-level DNS resolution ──────────────────────────────────────────────────

def resolve_domain(domain: str, record_type: str = "A") -> list[dict]:
    """
    Query each configured resolver and aggregate results.
    Returns a list of dicts: {ip, ttl, resolver, record_type}.
    De-duplicates IPs across resolvers but keeps the lowest TTL observed.
    """
    seen: dict[str, dict] = {}  # ip → best record

    for resolver_ip in DNS_RESOLVERS:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [resolver_ip]
        resolver.timeout    = DNS_QUERY_TIMEOUT
        resolver.lifetime   = DNS_QUERY_TIMEOUT

        try:
            answers = resolver.resolve(domain, record_type)
            for rdata in answers:
                ip = rdata.to_text()
                ttl = answers.rrset.ttl if answers.rrset else 300

                if ip not in seen or ttl < seen[ip]["ttl"]:
                    seen[ip] = {
                        "ip":          ip,
                        "ttl":         ttl,
                        "resolver":    resolver_ip,
                        "record_type": record_type,
                    }
        except dns.resolver.NXDOMAIN:
            logger.debug("%s — NXDOMAIN on resolver %s", domain, resolver_ip)
        except dns.resolver.NoAnswer:
            logger.debug("%s — no %s records on resolver %s", domain, record_type, resolver_ip)
        except dns.exception.DNSException as exc:
            logger.warning("%s — DNS error on %s: %s", domain, resolver_ip, exc)

    return list(seen.values())


# ─── Scheduler Loop ──────────────────────────────────────────────────────────

def _scheduler_loop(stop_event: threading.Event):
    logger.info("Scheduler loop started")
    
    while not stop_event.is_set():
        try:
            domains = get_all_domains(enabled_only=True)
            now = datetime.utcnow()
            
            for d in domains:
                domain_id = d["id"]
                domain = d["domain"]
                priority = d["priority"]
                interval = PRIORITY_INTERVALS.get(priority, MONITOR_INTERVAL_DEFAULT)
                
                last_checked_str = d.get("last_checked")
                due = False
                
                if not last_checked_str:
                    due = True
                else:
                    try:
                        # sqlite standard UTC ISO format (e.g. YYYY-MM-DDTHH:MM:SSZ)
                        last_dt = datetime.fromisoformat(last_checked_str.replace("Z", ""))
                        if (now - last_dt).total_seconds() >= interval:
                            due = True
                    except Exception as e:
                        logger.warning("Error parsing last_checked for domain %s: %s", domain, e)
                        due = True
                        
                if due:
                    with _engine_lock:
                        if domain_id not in _queued_or_running_ids:
                            _queued_or_running_ids.add(domain_id)
                            _task_queue.put((domain_id, domain, priority))
                            
        except Exception as exc:
            logger.error("Error in scheduler loop: %s", exc, exc_info=True)
            
        # Sleep in small steps to remain responsive to stop signals
        for _ in range(10):
            if stop_event.is_set():
                break
            time.sleep(1)
            
    logger.info("Scheduler loop stopped")


# ─── Worker Loop ─────────────────────────────────────────────────────────────

def _worker_loop(stop_event: threading.Event):
    from modules.analyzer import analyze_domain
    from modules.database import get_domain_by_id, insert_dns_record, set_domain_last_checked
    
    logger.debug("Worker thread started")
    
    while not stop_event.is_set():
        try:
            try:
                task = _task_queue.get(timeout=1.0)
            except queue.Empty:
                continue
                
            if task is None:  # Poison pill
                _task_queue.task_done()
                break
                
            domain_id, domain, priority = task
            
            # Verify domain is still enabled
            d_info = get_domain_by_id(domain_id)
            if not d_info or not d_info.get("enabled"):
                with _engine_lock:
                    _queued_or_running_ids.discard(domain_id)
                _task_queue.task_done()
                continue
                
            try:
                records = resolve_domain(domain, "A")
                logger.debug("%s — %d A record(s) received", domain, len(records))
                
                # Fetch GeoIP in bulk
                ips = [rec["ip"] for rec in records]
                geo_map = bulk_geo(ips)
                
                for rec in records:
                    geo = geo_map.get(rec["ip"], {})
                    insert_dns_record(
                        domain_id   = domain_id,
                        ip          = rec["ip"],
                        ttl         = rec["ttl"],
                        resolver    = rec["resolver"],
                        record_type = rec["record_type"],
                        asn         = geo.get("asn", ""),
                        asn_org     = geo.get("asn_org", ""),
                        country     = geo.get("country", ""),
                        city        = geo.get("city", ""),
                    )
                
                set_domain_last_checked(domain_id)
                analyze_domain(domain_id, domain)
                
            except Exception as exc:
                logger.error("Error processing domain %s (id=%d): %s", domain, domain_id, exc, exc_info=True)
            finally:
                with _engine_lock:
                    _queued_or_running_ids.discard(domain_id)
                _task_queue.task_done()
                
        except Exception as exc:
            logger.error("Error in worker thread execution loop: %s", exc, exc_info=True)


# ─── Engine lifecycle ──────────────────────────────────────────────────────────

def start_domain(domain_id: int, domain: str, priority: str = "standard"):
    """Queue a domain immediately for checking."""
    with _engine_lock:
        if domain_id not in _queued_or_running_ids:
            _queued_or_running_ids.add(domain_id)
            _task_queue.put((domain_id, domain, priority))
            logger.info("Domain %s queued immediately for check", domain)


def stop_domain(domain_id: int):
    """Signal stop for a domain. Enabled/disabled checks happen dynamically in worker loop."""
    logger.info("Domain id=%d monitoring will stop on next check or deletion", domain_id)


def start_all():
    """Load all enabled domains from DB and start worker threads & scheduler thread."""
    global _scheduler_thread, _worker_threads
    
    with _engine_lock:
        if _scheduler_thread and _scheduler_thread.is_alive():
            logger.debug("Engine already running")
            return
            
        _stop_event.clear()
        _queued_or_running_ids.clear()
        
        # Drain the queue
        while not _task_queue.empty():
            try:
                _task_queue.get_nowait()
                _task_queue.task_done()
            except queue.Empty:
                break
                
        # Start worker pool
        _worker_threads = []
        for i in range(10):  # 10 workers
            t = threading.Thread(
                target=_worker_loop,
                args=(_stop_event,),
                daemon=True,
                name=f"dns-worker-{i}"
            )
            _worker_threads.append(t)
            t.start()
            
        # Start scheduler
        _scheduler_thread = threading.Thread(
            target=_scheduler_loop,
            args=(_stop_event,),
            daemon=True,
            name="dns-scheduler"
        )
        _scheduler_thread.start()
        
    logger.info("Engine started (10 workers, scheduler running)")


def stop_all():
    """Gracefully stop all monitoring and scheduler threads."""
    global _scheduler_thread, _worker_threads
    
    _stop_event.set()
    logger.info("Engine stop signal set")
    
    # Put poison pills for workers
    for _ in range(len(_worker_threads)):
        _task_queue.put(None)
        
    # Wait for workers
    for t in _worker_threads:
        t.join(timeout=2.0)
        
    if _scheduler_thread:
        _scheduler_thread.join(timeout=2.0)
        
    with _engine_lock:
        _worker_threads = []
        _scheduler_thread = None
        _queued_or_running_ids.clear()
        
    logger.info("Engine stopped")


def get_engine_status() -> dict:
    """Return a snapshot of active threads and tasks."""
    active_workers = sum(1 for t in _worker_threads if t.is_alive())
    scheduler_active = _scheduler_thread is not None and _scheduler_thread.is_alive()
    total_active = active_workers + (1 if scheduler_active else 0)
    
    try:
        total_tracked = len(get_all_domains(enabled_only=True))
    except Exception:
        total_tracked = len(_queued_or_running_ids)
        
    return {
        "active_threads": total_active,
        "total_tracked":  total_tracked,
        "timestamp":      datetime.utcnow().isoformat(),
    }
