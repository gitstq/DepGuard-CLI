#!/usr/bin/env python3
"""
Threat database checker - Check packages against known vulnerability databases.
Uses OSV (Open Source Vulnerabilities) API.
Zero external dependencies.
"""

import json
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from depguard.utils.logger import get_logger
from depguard.utils.config import get_config

logger = get_logger(__name__)

# In-memory cache of known malicious packages (seeded from common threats)
_KNOWN_MALICIOUS = {
    "npm": set(),
    "pypi": set(),
}

# Common malicious package name patterns
_SUSPICIOUS_PATTERNS = [
    "crossenv",
    "cross-env.js",
    "babel-cli",
    "babel-runtime",
    "event-stream",
    "flatmap-stream",
    "lodash.loadash",
    "loadsh",
    "lod-ash",
    "vue-cli",
    "vue-service",
]


def _load_local_threat_db() -> dict:
    """Load locally cached threat database."""
    import os
    from depguard.utils.config import get_data_dir

    db_path = os.path.join(get_data_dir(), "threat_db.json")
    if os.path.exists(db_path):
        try:
            with open(db_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            pass
    return {"npm": {}, "pypi": {}, "last_updated": None}


def _check_osv_api(package_name: str, registry: str) -> list:
    """
    Query OSV API for known vulnerabilities.
    Returns list of vulnerability summaries.
    """
    config = get_config()
    if not config.get("threat_sources", {}).get("enabled", True):
        return []

    osv_url = config.get("threat_sources", {}).get(
        "osv_api", "https://api.osv.dev/v1"
    )

    # OSV uses different ecosystem names
    ecosystem_map = {"npm": "npm", "pypi": "PyPI"}
    ecosystem = ecosystem_map.get(registry, registry)

    payload = json.dumps({
        "version": "1.5.0",
        "package": {
            "name": package_name,
            "ecosystem": ecosystem,
        },
    }).encode("utf-8")

    req = Request(
        f"{osv_url}/query",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "DepGuard-CLI/1.0",
        },
    )

    try:
        with urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            vulns = data.get("vulns", [])
            return [
                {
                    "id": v.get("id", "unknown"),
                    "summary": v.get("summary", "No summary"),
                    "severity": v.get("database_specific", {}).get("severity", "unknown"),
                    "aliases": v.get("aliases", []),
                }
                for v in vulns[:10]  # Limit to 10 most relevant
            ]
    except (URLError, HTTPError, TimeoutError) as e:
        logger.debug(f"OSV API query failed: {e}")
        return []
    except Exception as e:
        logger.debug(f"OSV API error: {e}")
        return []


def check_threat_database(package_name: str, registry: str = "npm") -> dict:
    """
    Check if a package is in any known threat database.

    Returns:
        dict with keys: is_malicious, vulnerabilities, sources_checked
    """
    results = {
        "is_malicious": False,
        "vulnerabilities": [],
        "sources_checked": [],
    }

    # 1. Check local known-malicious list
    if package_name.lower() in _SUSPICIOUS_PATTERNS:
        results["is_malicious"] = True
        results["vulnerabilities"].append({
            "id": "LOCAL-PATTERN",
            "summary": f"Package name matches known malicious pattern",
            "severity": "CRITICAL",
            "aliases": [],
        })
    results["sources_checked"].append("local_patterns")

    # 2. Check local threat DB cache
    local_db = _load_local_threat_db()
    reg_data = local_db.get(registry, {})
    if package_name.lower() in reg_data:
        entry = reg_data[package_name.lower()]
        results["is_malicious"] = True
        results["vulnerabilities"].append({
            "id": entry.get("id", "CACHED"),
            "summary": entry.get("reason", "Flagged in local threat database"),
            "severity": entry.get("severity", "HIGH"),
            "aliases": [],
        })
    results["sources_checked"].append("local_cache")

    # 3. Check OSV API
    osv_vulns = _check_osv_api(package_name, registry)
    if osv_vulns:
        results["vulnerabilities"].extend(osv_vulns)
        # Only flag as malicious if there are critical/high vulns
        for vuln in osv_vulns:
            sev = vuln.get("severity", "").upper()
            if sev in ("CRITICAL", "HIGH"):
                results["is_malicious"] = True
                break
    results["sources_checked"].append("osv_api")

    return results
