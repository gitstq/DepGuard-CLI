#!/usr/bin/env python3
"""
Package age checker - Detect suspiciously new packages.
Zero external dependencies.
"""

from datetime import datetime, timezone, timedelta
from depguard.utils.logger import get_logger
from depguard.utils.config import get_config

logger = get_logger(__name__)


def check_package_age(published_at: str, total_versions: int, registry: str = "npm") -> dict:
    """
    Check if a package is suspiciously new.

    Returns:
        dict with keys: is_suspicious, age_hours, age_days, detail
    """
    config = get_config()
    max_age_hours = config.get("scan", {}).get("max_package_age_hours", 72)

    if not published_at:
        return {
            "is_suspicious": False,
            "age_hours": -1,
            "age_days": -1,
            "detail": "No publish date available",
        }

    try:
        # Parse various date formats
        # Handle npm's internal timestamp format (tmp/...)
        if published_at.startswith("tmp/"):
            return {
                "is_suspicious": False,
                "age_hours": -1,
                "age_days": -1,
                "detail": "Internal timestamp format (not parseable)",
            }

        published_at = published_at.replace("Z", "+00:00")
        if "+" not in published_at and published_at.count("-") <= 2:
            published_at += "+00:00"

        # Extract ISO date portion before timezone
        date_part = published_at.split("+")[0].split("-")[0] if "+" in published_at else published_at
        if "T" in date_part:
            date_part = date_part.split("T")[0]

        # Try ISO format first
        try:
            pub_date = datetime.fromisoformat(published_at.replace(" ", "T").split("+")[0] + "+00:00")
        except ValueError:
            # Fallback: try just the date portion
            pub_date = datetime.strptime(date_part[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        age = now - pub_date
        age_hours = age.total_seconds() / 3600
        age_days = age_hours / 24
    except (ValueError, TypeError) as e:
        logger.debug(f"Could not parse publish date '{published_at}': {e}")
        return {
            "is_suspicious": False,
            "age_hours": -1,
            "age_days": -1,
            "detail": f"Could not parse date: {published_at}",
        }

    # Suspiciousness criteria
    is_suspicious = False
    reasons = []

    # Very new package (< max_age_hours)
    if age_hours < max_age_hours:
        is_suspicious = True
        reasons.append(f"Published {age_hours:.1f}h ago (< {max_age_hours}h threshold)")

    # Very few versions (possible throwaway package)
    if total_versions <= 1 and age_days < 7:
        is_suspicious = True
        reasons.append(f"Only {total_versions} version(s) in {age_days:.1f} days")

    # Extremely new (< 24h) with many versions (possible squatting)
    if age_hours < 24 and total_versions > 50:
        is_suspicious = True
        reasons.append(f"Suspicious: {total_versions} versions in <24h")

    detail = "; ".join(reasons) if reasons else f"Published {age_days:.1f} days ago"

    return {
        "is_suspicious": is_suspicious,
        "age_hours": round(age_hours, 1),
        "age_days": round(age_days, 1),
        "total_versions": total_versions,
        "detail": detail,
    }
