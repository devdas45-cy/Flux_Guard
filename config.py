"""
FluxGuard - Fast-Flux Detection & Threat Intelligence Platform
Configuration and constants, dynamically fetched.
"""

import os
import json

SETTINGS_PATH = os.path.join(os.path.dirname(__file__), "db", "settings.json")

# Static defaults (if JSON setting is missing)
DEFAULTS = {
    "VIRUSTOTAL_API_KEY": "",
    "ABUSEIPDB_API_KEY":  "",
    
    "MONITOR_INTERVAL_DEFAULT": 300,
    "MONITOR_INTERVAL_HIGH": 60,
    "MONITOR_INTERVAL_PASSIVE": 1800,
    
    "DNS_QUERY_TIMEOUT": 5,
    
    "FLUX_TTL_THRESHOLD": 300,
    "FLUX_IP_ROTATION_THRESHOLD": 8,
    "FLUX_GEO_COUNTRY_THRESHOLD": 3,
    "FLUX_WINDOW_HOURS": 1,
    
    "SCORE_WEIGHT_TTL_LOW": 25,
    "SCORE_WEIGHT_TTL_VERY_LOW": 15,
    "SCORE_WEIGHT_IP_ROTATION": 30,
    "SCORE_WEIGHT_GEO_SPREAD": 20,
    "SCORE_WEIGHT_VT_HIT": 35,
    "SCORE_WEIGHT_ABUSEIPDB_HIT": 25,
    "SCORE_WEIGHT_FEED_MATCH": 20,
    
    "FEED_REFRESH_HOURS": 1,
    
    "ALERT_SCORE_CRITICAL": 80,
    "ALERT_SCORE_HIGH": 60,
    "ALERT_SCORE_MEDIUM": 40,
}

# Completely static configs
DNS_RESOLVERS = [
    "8.8.8.8",    # Google
    "1.1.1.1",    # Cloudflare
    "9.9.9.9",    # Quad9
]

OPENPHISH_FEED_URL  = "https://openphish.com/feed.txt"
PHISHTANK_FEED_URL  = "https://data.phishtank.com/data/online-valid.csv"

DB_PATH = os.path.join(os.path.dirname(__file__), "db", "fluxguard.db")

API_HOST = "0.0.0.0"
API_PORT = 8000


def get_all_settings() -> dict:
    """Read from settings.json and merge with defaults."""
    settings = dict(DEFAULTS)
    if os.path.exists(SETTINGS_PATH):
        try:
            with open(SETTINGS_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
                for k, v in saved.items():
                    if k in DEFAULTS:
                        # Cast to same type as default to prevent type errors
                        try:
                            settings[k] = type(DEFAULTS[k])(v)
                        except (ValueError, TypeError):
                            settings[k] = v
        except Exception:
            pass
            
    # Apply environment overrides if present
    env_vt = os.getenv("VIRUSTOTAL_API_KEY")
    if env_vt:
        settings["VIRUSTOTAL_API_KEY"] = env_vt
        
    env_abuse = os.getenv("ABUSEIPDB_API_KEY")
    if env_abuse:
        settings["ABUSEIPDB_API_KEY"] = env_abuse
        
    return settings


def save_settings(new_settings: dict):
    """Write new settings to settings.json."""
    os.makedirs(os.path.dirname(SETTINGS_PATH), exist_ok=True)
    filtered = {}
    for k, v in new_settings.items():
        if k in DEFAULTS:
            filtered[k] = v
    with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(filtered, f, indent=4)


# Dynamically return config variables on request
def __getattr__(name: str):
    if name in DEFAULTS:
        return get_all_settings()[name]
    raise AttributeError(f"module {__name__} has no attribute {name}")
