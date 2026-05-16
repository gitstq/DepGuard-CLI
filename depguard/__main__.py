#!/usr/bin/env python3
"""
DepGuard-CLI - Lightweight Dependency Package Security Interception Engine
轻量级依赖包安全拦截引擎

Usage:
    depguard scan <package_name> [--registry npm|pypi]    Scan a specific package
    depguard monitor [--port 8734] [--registry npm|pypi]  Start intercepting proxy
    depguard history [--limit 50]                          View scan history
    depguard stats                                         View security statistics
    depguard config                                        View/edit configuration
    depguard update-db                                     Update threat database
    depguard version                                       Show version info
"""

import sys
import os

# Ensure the package is importable when running from source
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from depguard.__init__ import __version__


def main():
    """Main entry point for DepGuard CLI."""
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help", "help"):
        print(__doc__)
        print(f"Version: {__version__}")
        print("\nCommands:")
        print("  scan <pkg>       Scan a package for security threats")
        print("  monitor          Start intercepting proxy server")
        print("  history          View scan history")
        print("  stats            View security statistics")
        print("  config           View/edit configuration")
        print("  update-db        Update threat database")
        print("  version          Show version info")
        sys.exit(0)

    command = args[0]

    if command == "version":
        print(f"DepGuard-CLI v{__version__}")
        sys.exit(0)

    if command == "scan":
        from depguard.core.scanner import scan_package
        scan_package(args[1:])
    elif command == "monitor":
        from depguard.proxy.server import start_proxy
        start_proxy(args[1:])
    elif command == "history":
        from depguard.core.history import show_history
        show_history(args[1:])
    elif command == "stats":
        from depguard.core.stats import show_stats
        show_stats()
    elif command == "config":
        from depguard.core.config import manage_config
        manage_config(args[1:])
    elif command == "update-db":
        from depguard.scanners.database import update_database
        update_database()
    else:
        print(f"Unknown command: {command}")
        print("Run 'depguard --help' for usage information.")
        sys.exit(1)


if __name__ == "__main__":
    main()
