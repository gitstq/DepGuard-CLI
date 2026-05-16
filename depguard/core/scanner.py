#!/usr/bin/env python3
"""
Core scanner module - Package security scanning engine.
"""

import json
import os
import sys
import time
import hashlib
from datetime import datetime, timezone, timedelta
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from urllib.parse import urlencode

from depguard.utils.logger import get_logger
from depguard.utils.config import get_config, get_data_dir
from depguard.scanners.age_checker import check_package_age
from depguard.scanners.threat_db import check_threat_database
from depguard.scanners.permission_checker import check_permission_risk
from depguard.scanners.name_checker import check_name_similarity

logger = get_logger(__name__)


def _fetch_registry_info(package_name: str, registry: str = "npm") -> dict:
    """Fetch package metadata from the registry API."""
    registry_urls = {
        "npm": f"https://registry.npmjs.org/{package_name}",
        "pypi": f"https://pypi.org/pypi/{package_name}/json",
    }

    url = registry_urls.get(registry)
    if not url:
        logger.error(f"Unsupported registry: {registry}")
        return {}

    headers = {"User-Agent": "DepGuard-CLI/1.0 (Security Scanner)"}
    req = Request(url, headers=headers)

    try:
        with urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except HTTPError as e:
        if e.code == 404:
            logger.warning(f"Package '{package_name}' not found on {registry}")
        else:
            logger.error(f"Registry error ({e.code}): {e.reason}")
        return {}
    except URLError as e:
        logger.error(f"Network error: {e.reason}")
        return {}
    except Exception as e:
        logger.error(f"Unexpected error fetching package info: {e}")
        return {}


def _calculate_risk_score(results: dict) -> dict:
    """Calculate overall risk score from individual check results."""
    score = 0
    max_score = 100
    risk_factors = []

    # Threat database hit (critical)
    if results.get("threat_db", {}).get("is_malicious"):
        score += 50
        risk_factors.append("🚨 Known malicious package in threat database")

    # Package age check
    age_result = results.get("age_check", {})
    if age_result.get("is_suspicious"):
        age_hours = age_result.get("age_hours", 0)
        if age_hours < 24:
            score += 30
            risk_factors.append(f"⚠️ Very new package ({age_hours:.1f}h old)")
        elif age_hours < 72:
            score += 15
            risk_factors.append(f"⚡ Recently published ({age_hours:.1f}h old)")

    # Permission risk
    perm_result = results.get("permission_check", {})
    if perm_result.get("risk_level") == "high":
        score += 20
        risk_factors.append("🔴 High-risk install scripts detected")
    elif perm_result.get("risk_level") == "medium":
        score += 10
        risk_factors.append("🟡 Medium-risk install scripts detected")

    # Name similarity (typosquatting)
    name_result = results.get("name_check", {})
    if name_result.get("is_suspicious"):
        score += 25
        similar_to = name_result.get("similar_to", "unknown")
        risk_factors.append(f"🔤 Possible typosquatting (similar to '{similar_to}')")

    score = min(score, max_score)

    if score >= 60:
        level = "CRITICAL"
        emoji = "🔴"
    elif score >= 40:
        level = "HIGH"
        emoji = "🟠"
    elif score >= 20:
        level = "MEDIUM"
        emoji = "🟡"
    elif score > 0:
        level = "LOW"
        emoji = "🟢"
    else:
        level = "SAFE"
        emoji = "✅"

    return {
        "score": score,
        "level": level,
        "emoji": emoji,
        "factors": risk_factors,
    }


def _save_scan_result(package_name: str, registry: str, results: dict, risk: dict):
    """Save scan result to history file."""
    data_dir = get_data_dir()
    history_file = os.path.join(data_dir, "scan_history.jsonl")

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "package": package_name,
        "registry": registry,
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "risk_factors": risk["factors"],
        "details": {
            "threat_db": results.get("threat_db", {}),
            "age_check": results.get("age_check", {}),
            "permission_check": results.get("permission_check", {}),
            "name_check": results.get("name_check", {}),
        },
    }

    try:
        with open(history_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception as e:
        logger.error(f"Failed to save scan history: {e}")


def scan_package(args: list):
    """Scan a package for security threats."""
    if not args:
        print("Usage: depguard scan <package_name> [--registry npm|pypi]")
        sys.exit(1)

    package_name = args[0]
    registry = "npm"
    for i, arg in enumerate(args):
        if arg == "--registry" and i + 1 < len(args):
            registry = args[i + 1].lower()

    config = get_config()
    print(f"\n{'='*60}")
    print(f"🛡️  DepGuard Security Scan")
    print(f"{'='*60}")
    print(f"📦 Package: {package_name}")
    print(f"🌐 Registry: {registry}")
    print(f"{'='*60}\n")

    # Fetch package info
    print("📡 Fetching package metadata...")
    pkg_info = _fetch_registry_info(package_name, registry)
    if not pkg_info:
        print(f"❌ Could not fetch package information for '{package_name}'")
        print("   The package may not exist or the registry is unreachable.")
        sys.exit(1)

    # Extract publish info
    if registry == "npm":
        latest = pkg_info.get("dist-tags", {}).get("latest", {})
        versions = pkg_info.get("versions", {})
        latest_version = latest or list(versions.keys())[-1] if versions else "unknown"
        publish_info = versions.get(latest_version, {})
        published_at = publish_info.get("published_at", "") or publish_info.get("_npmOperationalInternal", {}).get("tmp", "")
        scripts = publish_info.get("scripts", {})
        maintainer = pkg_info.get("maintainers", [{}])
        author = maintainer[0].get("name", "unknown") if maintainer else "unknown"
        description = pkg_info.get("description", "No description")
        license_info = pkg_info.get("license", "unknown")
        total_versions = len(versions)
        last_modified = pkg_info.get("modified", "")
    else:  # pypi
        info = pkg_info.get("info", {})
        latest_version = info.get("version", "unknown")
        published_at = info.get("release_date", "") or ""
        author = info.get("author", "unknown")
        description = info.get("summary", "No description")
        license_info = info.get("license", "unknown") or info.get("license_expression", "unknown")
        total_versions = len(pkg_info.get("releases", {}))
        last_modified = ""
        scripts = {}
        publish_info = info

    print(f"📋 Package Info:")
    print(f"   Version: {latest_version}")
    print(f"   Author: {author}")
    print(f"   License: {license_info}")
    print(f"   Total Versions: {total_versions}")
    print(f"   Description: {description[:100]}{'...' if len(description) > 100 else ''}")
    print()

    # Run security checks
    results = {}

    # 1. Threat database check
    print("🔍 Checking threat database...")
    results["threat_db"] = check_threat_database(package_name, registry)

    # 2. Package age check
    print("⏰ Analyzing package age...")
    results["age_check"] = check_package_age(published_at, total_versions, registry)

    # 3. Permission/risk check
    print("🔐 Analyzing install scripts & permissions...")
    results["permission_check"] = check_permission_risk(scripts, publish_info, registry)

    # 4. Name similarity check (typosquatting)
    print("🔤 Checking name similarity (typosquatting)...")
    results["name_check"] = check_name_similarity(package_name, registry)

    # Calculate risk
    print("\n📊 Calculating risk score...")
    risk = _calculate_risk_score(results)

    # Display results
    print(f"\n{'='*60}")
    print(f"   Risk Score: {risk['score']}/100")
    print(f"   Risk Level: {risk['emoji']} {risk['level']}")
    print(f"{'='*60}\n")

    if risk["factors"]:
        print("⚠️  Risk Factors:")
        for factor in risk["factors"]:
            print(f"   • {factor}")
        print()
    else:
        print("✅ No risk factors detected. Package appears safe.\n")

    # Detailed results
    print("📋 Detailed Check Results:")
    print(f"   Threat Database:  {'🚨 MALICIOUS' if results['threat_db'].get('is_malicious') else '✅ Clean'}")
    age_status = "⚠️ Suspicious" if results["age_check"].get("is_suspicious") else "✅ OK"
    age_detail = results["age_check"].get("detail", "")
    print(f"   Package Age:      {age_status} {age_detail}")
    perm_level = results["permission_check"].get("risk_level", "none")
    perm_emoji = {"high": "🔴", "medium": "🟡", "low": "🟢", "none": "✅"}.get(perm_level, "✅")
    print(f"   Permission Risk:  {perm_emoji} {perm_level.upper()}")
    name_status = "⚠️ Suspicious" if results["name_check"].get("is_suspicious") else "✅ OK"
    print(f"   Name Check:       {name_status}")

    # Save to history
    _save_scan_result(package_name, registry, results, risk)

    # Verdict
    print(f"\n{'='*60}")
    if risk["level"] in ("CRITICAL", "HIGH"):
        print(f"🚨 VERDICT: DO NOT INSTALL - High security risk detected!")
        print(f"   This package may contain malicious code or pose a")
        print(f"   significant security threat to your system.")
    elif risk["level"] == "MEDIUM":
        print(f"⚡ VERDICT: CAUTION - Medium risk detected.")
        print(f"   Review the risk factors above before installing.")
    else:
        print(f"✅ VERDICT: SAFE to install.")
        print(f"   No significant security threats detected.")
    print(f"{'='*60}\n")

    sys.exit(1 if risk["level"] in ("CRITICAL", "HIGH") else 0)
