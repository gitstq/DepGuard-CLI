#!/usr/bin/env python3
"""
Security statistics viewer.
Zero external dependencies.
"""

import json
import os
from collections import Counter
from datetime import datetime, timezone

from depguard.utils.config import get_data_dir


def show_stats():
    """Display security statistics."""
    data_dir = get_data_dir()
    history_file = os.path.join(data_dir, "scan_history.jsonl")

    if not os.path.exists(history_file):
        print("📭 No scan data available yet.")
        print("   Run 'depguard scan <package>' to start scanning.")
        return

    try:
        with open(history_file, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except IOError:
        print("❌ Could not read scan history.")
        return

    records = []
    for line in lines:
        try:
            records.append(json.loads(line.strip()))
        except json.JSONDecodeError:
            continue

    if not records:
        print("📭 No scan data available yet.")
        return

    print(f"\n{'='*60}")
    print(f"📊 DepGuard Security Statistics")
    print(f"{'='*60}\n")

    # Overall stats
    total = len(records)
    level_counts = Counter(r.get("risk_level", "UNKNOWN") for r in records)
    registry_counts = Counter(r.get("registry", "unknown") for r in records)
    avg_score = sum(r.get("risk_score", 0) for r in records) / total

    print(f"📈 Overview:")
    print(f"   Total Scans:    {total}")
    print(f"   Average Score:  {avg_score:.1f}/100")
    print()

    print(f"🎯 Risk Distribution:")
    level_emojis = {
        "SAFE": "✅", "LOW": "🟢", "MEDIUM": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"
    }
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"]:
        count = level_counts.get(level, 0)
        emoji = level_emojis.get(level, "❓")
        bar = "█" * count
        print(f"   {emoji} {level:<10} {count:>4}  {bar}")
    print()

    print(f"🌐 Registry Breakdown:")
    for reg, count in registry_counts.most_common():
        pct = (count / total) * 100
        bar = "█" * int(pct / 5)
        print(f"   {reg:<8} {count:>4} ({pct:.0f}%)  {bar}")
    print()

    # Top risk factors
    all_factors = []
    for r in records:
        all_factors.extend(r.get("risk_factors", []))
    factor_counts = Counter(all_factors)

    if factor_counts:
        print(f"⚠️  Most Common Risk Factors:")
        for factor, count in factor_counts.most_common(5):
            print(f"   • {factor} ({count}x)")
        print()

    # Recent activity
    if len(records) >= 2:
        first = records[-1].get("timestamp", "")
        last = records[0].get("timestamp", "")
        print(f"📅 Activity Period:")
        print(f"   First scan: {first[:19].replace('T', ' ')}")
        print(f"   Latest scan: {last[:19].replace('T', ' ')}")
        print()

    print(f"{'='*60}\n")
