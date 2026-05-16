#!/usr/bin/env python3
"""
Configuration management utility.
Zero external dependencies.
"""

import json
import os
import sys
from datetime import datetime, timezone


def get_data_dir() -> str:
    """Get the data directory for DepGuard."""
    data_dir = os.environ.get(
        "DEPGUARD_DATA_DIR",
        os.path.join(os.path.expanduser("~"), ".depguard"),
    )
    os.makedirs(data_dir, exist_ok=True)
    return data_dir


def get_config_path() -> str:
    """Get the configuration file path."""
    return os.path.join(get_data_dir(), "config.json")


def get_default_config() -> dict:
    """Return default configuration."""
    return {
        "version": "1.0.0",
        "scan": {
            "max_package_age_hours": 72,
            "block_malicious": True,
            "block_typosquat": True,
            "block_new_packages": False,
        },
        "proxy": {
            "enabled": False,
            "port": 8734,
            "host": "127.0.0.1",
            "intercept_npm": True,
            "intercept_pip": True,
        },
        "registries": {
            "npm": "https://registry.npmjs.org",
            "pypi": "https://pypi.org/pypi",
        },
        "threat_sources": {
            "osv_api": "https://api.osv.dev/v1",
            "enabled": True,
        },
        "history": {
            "enabled": True,
            "max_entries": 1000,
        },
    }


def get_config() -> dict:
    """Load configuration, creating default if needed."""
    config_path = get_config_path()
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                config = json.load(f)
            # Merge with defaults for any missing keys
            default = get_default_config()
            _deep_merge(config, default)
            return config
        except (json.JSONDecodeError, IOError) as e:
            print(f"Warning: Could not load config ({e}), using defaults")
            return get_default_config()
    else:
        config = get_default_config()
        save_config(config)
        return config


def save_config(config: dict):
    """Save configuration to file."""
    config_path = get_config_path()
    try:
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2, ensure_ascii=False)
    except IOError as e:
        print(f"Error: Could not save config ({e})")


def _deep_merge(base: dict, override: dict):
    """Deep merge override into base (in-place)."""
    for key, value in override.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        elif key not in base:
            base[key] = value
