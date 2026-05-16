#!/usr/bin/env python3
"""
Scan history viewer.
Zero external dependencies.
"""

import json
import os
import sys
from datetime import datetime, timezone

from depguard.utils.config import get_data_dir
from depguard.utils.logger import get_logger

logger = get_logger(__name__)


def show_history(args: list):
    """Display scan history."""
    data_dir = get_data_dir()
    history_file = os.path.join(data_dir, "scan_history.jsonl")

    limit = 50
    for i, arg in enumerate(args):
        if arg == "--limit" and i + 1 < len(args):
            limit = int(args[i + 1])

    if not os.path.exists(history_file):
        print("📭 No scan history found.")
        print("   Run 'depguard scan <package>' to start scanning.")
        return

    try:
        with open(history_file, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except IOError as e:
        print(f"❌ Could not read history: {e}")
        return

    if not lines:
        print("📭 No scan history found.")
        return

    # Parse and sort by timestamp (newest first)
    records = []
    for line in lines:
        try:
            record = json.loads(line.strip())
            records.append(record)
        except json.JSONDecodeError:
            continue

    records.sort(key=lambda r: r.get("timestamp", ""), reverse=True)
    records = records[:limit]

    print(f"\n{'='*80}")
    print(f"📋 DepGuard Scan History (showing {len(records)} most recent)")
    print(f"{'='*80}\n")

    # Header
    print(f"{'Time':<22} {'Package':<25} {'Registry':<8} {'Score':<8} {'Level':<10}")
    print(f"{'-'*22} {'-'*25} {'-'*8} {'-'*8} {'-'*10}")

    for record in records:
        timestamp = record.get("timestamp", "")[:19].replace("T", " ")
        package = record.get("package", "unknown")[:24]
        registry = record.get("registry", "unknown")
        score = record.get("risk_score", 0)
        level = record.get("risk_level", "UNKNOWN")

        level_emoji = {
            "SAFE": "✅",
            "LOW": "🟢",
            "MEDIUM": "🟡",
            "HIGH": "🟠",
            "CRITICAL": "🔴",
        }.get(level, "❓")

        print(f"{timestamp:<22} {package:<25} {registry:<8} {score:<8} {level_emoji} {level}")

    # Summary
    total = len(records)
    safe = sum(1 for r in records if r.get("risk_level") == "SAFE")
    risky = sum(1 for r in records if r.get("risk_level") in ("HIGH", "CRITICAL"))

    print(f"\n📊 Summary: {total} scans | ✅ {safe} safe | 🚨 {risky} risky")
    print()
