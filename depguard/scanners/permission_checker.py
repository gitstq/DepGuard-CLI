#!/usr/bin/env python3
"""
Permission checker - Analyze install scripts and package permissions for risk.
Zero external dependencies.
"""

import re
from depguard.utils.logger import get_logger

logger = get_logger(__name__)

# Dangerous patterns found in install scripts
_DANGEROUS_PATTERNS = [
    # Network exfiltration
    (r"(curl|wget|fetch|requests?\.)\s+.*https?://", "network_request", "HIGH"),
    (r"\b(eval|Function)\s*\(", "eval_usage", "HIGH"),
    (r"\bexec\s*\(", "exec_usage", "HIGH"),
    (r"\bchild_process\b", "child_process", "HIGH"),
    (r"\bos\.system\b|\bsubprocess\b", "system_command", "HIGH"),
    (r"\bfs\.(write|unlink|rmdir)\b", "file_write", "MEDIUM"),
    (r"\bopen\s*\(.*['\"]w", "file_write_py", "MEDIUM"),
    (r"\bshutil\.(rmtree|move|copy)\b", "file_operation", "MEDIUM"),
    (r"\b__import__\s*\(", "dynamic_import", "MEDIUM"),
    (r"\bimportlib\.", "dynamic_import", "LOW"),
    (r"\.on\(['\"](?:pre|post)(?:install|publish)", "lifecycle_hook", "MEDIUM"),
    (r"process\.env", "env_access", "LOW"),
    (r"os\.environ", "env_access_py", "LOW"),
    (r"\bchmod\s+[0-7]{3,4}", "permission_change", "MEDIUM"),
    (r"\bsocket\b|\bSockets\b", "network_socket", "HIGH"),
    (r"\bbind\b.*\bport\b|\blisten\b", "port_binding", "HIGH"),
    # Obfuscation indicators
    (r"\\x[0-9a-f]{2}", "hex_encoding", "MEDIUM"),
    (r"\\u[0-9a-f]{4}", "unicode_escape", "LOW"),
    (r"atob\b|btoa\b|base64", "base64_encoding", "LOW"),
    (r"String\.fromCharCode", "charcode_construction", "MEDIUM"),
]

# Files that should not be modified by packages
_SENSITIVE_PATHS = [
    r"/etc/(passwd|shadow|hosts|sudoers)",
    r"\.ssh/",
    r"\.gnupg/",
    r"\.aws/",
    r"\.config/(git|npm|pip)",
    r"bashrc|zshrc|profile",
    r"crontab",
]


def _analyze_scripts(scripts: dict, registry: str = "npm") -> dict:
    """Analyze install/post-install scripts for dangerous patterns."""
    findings = []
    script_text = json.dumps(scripts) if isinstance(scripts, dict) else str(scripts)

    for pattern, category, severity in _DANGEROUS_PATTERNS:
        matches = re.findall(pattern, script_text, re.IGNORECASE)
        if matches:
            findings.append({
                "category": category,
                "severity": severity,
                "pattern": pattern[:50],
                "match_count": len(matches),
            })

    return findings


def _analyze_files(pkg_info: dict, registry: str = "npm") -> dict:
    """Analyze package file list for sensitive path access."""
    findings = []

    if registry == "npm":
        files = pkg_info.get("files", [])
        file_list = json.dumps(files) if isinstance(files, list) else str(files)
    else:
        urls = pkg_info.get("urls", {})
        file_list = json.dumps(urls)

    for pattern in _SENSITIVE_PATHS:
        if re.search(pattern, file_list, re.IGNORECASE):
            findings.append({
                "category": "sensitive_path",
                "severity": "HIGH",
                "pattern": pattern,
            })

    return findings


def _analyze_dependencies(pkg_info: dict, registry: str = "npm") -> dict:
    """Analyze dependency chain for suspicious patterns."""
    findings = []

    if registry == "npm":
        latest_version = pkg_info.get("dist-tags", {}).get("latest", "")
        versions = pkg_info.get("versions", {})
        version_data = versions.get(latest_version, {})
        deps = version_data.get("dependencies", {})
        dev_deps = version_data.get("devDependencies", {})
    else:
        info = pkg_info.get("info", {})
        deps = info.get("requires_dist", {}) or {}
        dev_deps = {}

    total_deps = len(deps) + len(dev_deps)

    # Flag packages with unusually many dependencies
    if total_deps > 200:
        findings.append({
            "category": "excessive_dependencies",
            "severity": "MEDIUM",
            "count": total_deps,
        })

    # Check for suspicious dependency names
    dep_names = list(deps.keys()) + list(dev_deps.keys())
    suspicious_deps = [d for d in dep_names if _looks_suspicious(d)]
    if suspicious_deps:
        findings.append({
            "category": "suspicious_dependencies",
            "severity": "HIGH",
            "packages": suspicious_deps[:5],
        })

    return findings


def _looks_suspicious(name: str) -> bool:
    """Check if a dependency name looks suspicious (typosquatting)."""
    name = name.lower()
    # Common legit packages that get typosquatted
    popular = [
        "lodash", "express", "react", "vue", "angular", "jquery",
        "moment", "axios", "request", "underscore", "bluebird",
        "async", "webpack", "babel", "eslint", "prettier",
        "requests", "numpy", "pandas", "flask", "django",
    ]
    for pkg in popular:
        if name != pkg and _levenshtein(name, pkg) <= 2:
            return True
    return False


def _levenshtein(s1: str, s2: str) -> int:
    """Calculate Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return _levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)

    prev_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row

    return prev_row[-1]


def check_permission_risk(scripts: dict, pkg_info: dict, registry: str = "npm") -> dict:
    """
    Analyze package for permission-related risks.

    Returns:
        dict with keys: risk_level, findings, summary
    """
    all_findings = []

    # Analyze install scripts
    script_findings = _analyze_scripts(scripts, registry)
    all_findings.extend(script_findings)

    # Analyze file access
    file_findings = _analyze_files(pkg_info, registry)
    all_findings.extend(file_findings)

    # Analyze dependencies
    dep_findings = _analyze_dependencies(pkg_info, registry)
    all_findings.extend(dep_findings)

    # Determine overall risk level
    high_count = sum(1 for f in all_findings if f.get("severity") == "HIGH")
    medium_count = sum(1 for f in all_findings if f.get("severity") == "MEDIUM")
    low_count = sum(1 for f in all_findings if f.get("severity") == "LOW")

    if high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif medium_count >= 2:
        risk_level = "medium"
    elif medium_count >= 1 or low_count >= 3:
        risk_level = "low"
    else:
        risk_level = "none"

    summary_parts = []
    if high_count:
        summary_parts.append(f"{high_count} high-risk")
    if medium_count:
        summary_parts.append(f"{medium_count} medium-risk")
    if low_count:
        summary_parts.append(f"{low_count} low-risk")

    return {
        "risk_level": risk_level,
        "findings": all_findings[:10],  # Limit output
        "summary": f"{', '.join(summary_parts)} issue(s) detected" if summary_parts else "No issues detected",
        "counts": {"high": high_count, "medium": medium_count, "low": low_count},
    }


# Need json import at top
import json
