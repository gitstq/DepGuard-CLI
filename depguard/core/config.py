#!/usr/bin/env python3
"""
Configuration management CLI.
Zero external dependencies.
"""

import json
import os
import sys

from depguard.utils.config import get_config, save_config, get_config_path, get_data_dir


def manage_config(args: list):
    """Manage DepGuard configuration."""
    if not args or args[0] in ("show", "view"):
        _show_config()
    elif args[0] == "edit":
        _edit_config()
    elif args[0] == "reset":
        _reset_config()
    elif args[0] == "path":
        print(get_config_path())
    elif args[0] == "dir":
        print(get_data_dir())
    else:
        print("Usage: depguard config [show|edit|reset|path|dir]")
        sys.exit(1)


def _show_config():
    """Display current configuration."""
    config = get_config()
    config_path = get_config_path()

    print(f"\n{'='*60}")
    print(f"⚙️  DepGuard Configuration")
    print(f"{'='*60}")
    print(f"📁 Config file: {config_path}")
    print(f"📁 Data directory: {get_data_dir()}")
    print(f"{'='*60}\n")

    # Mask sensitive values
    display_config = json.dumps(config, indent=2, ensure_ascii=False)
    print(display_config)
    print()


def _edit_config():
    """Open configuration for editing."""
    config_path = get_config_path()

    # Try to open with system editor
    editor = os.environ.get("EDITOR", os.environ.get("VISUAL", "nano"))
    if editor:
        os.system(f"{editor} {config_path}")
    else:
        print(f"❌ No editor found. Edit manually: {config_path}")
        print("   Set EDITOR environment variable to your preferred editor.")


def _reset_config():
    """Reset configuration to defaults."""
    from depguard.utils.config import get_default_config
    default = get_default_config()
    save_config(default)
    print("✅ Configuration reset to defaults.")
