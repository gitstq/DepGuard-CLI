#!/usr/bin/env python3
"""
Threat database updater - Fetch and cache threat intelligence.
Zero external dependencies.
"""

import json
import os
import sys
from datetime import datetime, timezone
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

from depguard.utils.logger import get_logger
from depguard.utils.config import get_data_dir

logger = get_logger(__name__)


def update_database():
    """Update local threat database from remote sources."""
    data_dir = get_data_dir()
    db_path = os.path.join(data_dir, "threat_db.json")

    print("🔄 Updating threat database...")
    print()

    db = {"npm": {}, "pypi": {}, "last_updated": None}

    # 1. Fetch from OSV API - recent npm advisories
    print("📡 Fetching npm advisories from OSV...")
    npm_count = _fetch_osv_ecosystem("npm", db)
    print(f"   ✅ Fetched {npm_count} npm advisories")

    # 2. Fetch PyPI advisories
    print("📡 Fetching PyPI advisories from OSV...")
    pypi_count = _fetch_osv_ecosystem("pypi", db)
    print(f"   ✅ Fetched {pypi_count} PyPI advisories")

    # 3. Save database
    db["last_updated"] = datetime.now(timezone.utc).isoformat()
    try:
        with open(db_path, "w", encoding="utf-8") as f:
            json.dump(db, f, indent=2, ensure_ascii=False)
        print()
        print(f"✅ Threat database updated successfully!")
        print(f"   📁 Location: {db_path}")
        print(f"   📊 Total entries: {len(db.get('npm', {}))} npm + {len(db.get('pypi', {}))} PyPI")
        print(f"   🕐 Updated: {db['last_updated']}")
    except IOError as e:
        print(f"❌ Failed to save database: {e}")
        sys.exit(1)


def _fetch_osv_ecosystem(ecosystem: str, db: dict) -> int:
    """Fetch recent vulnerabilities for an ecosystem from OSV."""
    osv_url = "https://api.osv.dev/v1/query"
    ecosystem_map = {"npm": "npm", "pypi": "PyPI"}

    # Query for recent vulnerabilities (last 90 days)
    from datetime import timedelta
    ninety_days_ago = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%dT00:00:00Z")

    payload = json.dumps({
        "version": "1.5.0",
        "ecosystem": ecosystem_map.get(ecosystem, ecosystem),
        "published": ninety_days_ago,
    }).encode("utf-8")

    req = Request(
        osv_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "DepGuard-CLI/1.0",
        },
    )

    try:
        with urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            vulns = data.get("vulns", [])

            count = 0
            for vuln in vulns:
                # Extract affected package names
                affected = vuln.get("affected", [])
                for pkg in affected:
                    pkg_info = pkg.get("package", {})
                    pkg_name = pkg_info.get("name", "")
                    if not pkg_name:
                        continue

                    severity = "UNKNOWN"
                    db_specific = vuln.get("database_specific", {})
                    if isinstance(db_specific, dict):
                        severity = db_specific.get("severity", "UNKNOWN")

                    # Use the highest severity
                    existing = db.get(ecosystem, {}).get(pkg_name.lower())
                    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
                    if not existing or severity_order.get(severity, 0) > severity_order.get(existing.get("severity", "UNKNOWN"), 0):
                        db.setdefault(ecosystem, {})[pkg_name.lower()] = {
                            "id": vuln.get("id", "unknown"),
                            "summary": vuln.get("summary", "No summary")[:200],
                            "severity": severity,
                            "reason": f"Known vulnerability: {vuln.get('id', '')}",
                            "published": vuln.get("published", ""),
                        }
                    count += 1

            return count
    except (URLError, HTTPError, TimeoutError) as e:
        logger.error(f"Failed to fetch {ecosystem} advisories: {e}")
        return 0
    except Exception as e:
        logger.error(f"Error processing {ecosystem} advisories: {e}")
        return 0
