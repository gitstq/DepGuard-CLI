#!/usr/bin/env python3
"""
Name similarity checker - Detect typosquatting attacks.
Zero external dependencies.
"""

from depguard.utils.logger import get_logger

logger = get_logger(__name__)

# Top popular packages that are commonly typosquatted
_POPULAR_PACKAGES = {
    "npm": [
        "lodash", "express", "react", "react-dom", "vue", "angular",
        "jquery", "moment", "axios", "request", "underscore", "bluebird",
        "async", "webpack", "babel", "eslint", "prettier", "jest",
        "mocha", "chai", "gulp", "grunt", "coffee-script", "typescript",
        "node-sass", "bootstrap", "font-awesome", "material-ui",
        "next", "nuxt", "svelte", "electron", "tauri", "vite",
        "tailwindcss", "postcss", "sass", "less", "stylus",
        "socket.io", "mongoose", "sequelize", "prisma", "knex",
        "passport", "jsonwebtoken", "bcrypt", "cors", "helmet",
        "dotenv", "config", "debug", "chalk", "commander", "inquirer",
        "yargs", "ora", "figlet", "cli-table", "inquirer",
        "npm", "yarn", "pnpm", "corepack",
    ],
    "pypi": [
        "requests", "numpy", "pandas", "flask", "django", "fastapi",
        "scipy", "scikit-learn", "tensorflow", "pytorch", "torch",
        "pillow", "opencv-python", "matplotlib", "seaborn",
        "pytest", "selenium", "beautifulsoup4", "lxml",
        "click", "typer", "rich", "pydantic", "sqlalchemy",
        "celery", "redis", "boto3", "aiohttp", "httpx",
        "setuptools", "pip", "wheel", "virtualenv",
        "python-dateutil", "six", "certifi", "urllib3",
        "idna", "chardet", "charset-normalizer",
    ],
}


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


def _jaro_winkler(s1: str, s2: str) -> float:
    """Calculate Jaro-Winkler similarity between two strings."""
    if s1 == s2:
        return 1.0

    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0

    match_distance = max(len1, len2) // 2 - 1
    if match_distance < 0:
        match_distance = 0

    s1_matches = [False] * len1
    s2_matches = [False] * len2

    matches = 0
    transpositions = 0

    for i in range(len1):
        start = max(0, i - match_distance)
        end = min(i + match_distance + 1, len2)

        for j in range(start, end):
            if s2_matches[j] or s1[i] != s2[j]:
                continue
            s1_matches[i] = True
            s2_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 0.0

    k = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            transpositions += 1
        k += 1

    jaro = (
        matches / len1
        + matches / len2
        + (matches - transpositions / 2) / matches
    ) / 3.0

    # Winkler modification
    prefix = 0
    for i in range(min(len1, len2, 4)):
        if s1[i] == s2[i]:
            prefix += 1
        else:
            break

    return jaro + prefix * 0.1 * (1 - jaro)


def _check_char_swap(name: str, popular: str) -> bool:
    """Check if name is a character swap of a popular package."""
    if len(name) != len(popular):
        return False
    diff_positions = sum(1 for a, b in zip(name, popular) if a != b)
    return diff_positions == 2


def check_name_similarity(package_name: str, registry: str = "npm") -> dict:
    """
    Check if a package name is suspiciously similar to popular packages.

    Returns:
        dict with keys: is_suspicious, similar_to, similarity_score, method
    """
    name_lower = package_name.lower().replace("-", "").replace("_", "").replace(".", "")
    popular = _POPULAR_PACKAGES.get(registry, _POPULAR_PACKAGES["npm"])

    best_match = None
    best_score = 0.0
    best_method = None

    for pkg in popular:
        pkg_clean = pkg.lower().replace("-", "").replace("_", "").replace(".", "")

        # Exact match (not suspicious - it IS the package)
        if name_lower == pkg_clean:
            continue

        # Skip if lengths are too different
        if abs(len(name_lower) - len(pkg_clean)) > 3:
            continue

        # Levenshtein distance check
        lev_dist = _levenshtein(name_lower, pkg_clean)
        max_len = max(len(name_lower), len(pkg_clean))
        lev_similarity = 1 - (lev_dist / max_len) if max_len > 0 else 0

        # Jaro-Winkler similarity
        jw_sim = _jaro_winkler(name_lower, pkg_clean)

        # Character swap check
        is_swap = _check_char_swap(name_lower, pkg_clean)

        # Determine if this is suspicious
        is_suspicious = False
        method = None

        if lev_dist <= 1 and lev_dist > 0:
            is_suspicious = True
            method = "levenshtein_1"
        elif lev_dist <= 2 and jw_sim > 0.9:
            is_suspicious = True
            method = "levenshtein_2_high_sim"
        elif jw_sim > 0.92:
            is_suspicious = True
            method = "jaro_winkler_high"
        elif is_swap:
            is_suspicious = True
            method = "char_swap"

        # Check for prefix/suffix additions
        if pkg_clean.startswith(name_lower) and len(pkg_clean) - len(name_lower) <= 2:
            is_suspicious = True
            method = "prefix_match"
        elif name_lower.startswith(pkg_clean) and len(name_lower) - len(pkg_clean) <= 2:
            is_suspicious = True
            method = "suffix_addition"

        if is_suspicious and jw_sim > best_score:
            best_match = pkg
            best_score = jw_sim
            best_method = method

    return {
        "is_suspicious": best_match is not None,
        "similar_to": best_match or "none",
        "similarity_score": round(best_score, 4),
        "method": best_method or "none",
    }
