#!/usr/bin/env python3
"""
Logger utility - Colorful terminal logging.
Zero external dependencies.
"""

import sys
import os


class ColorLogger:
    """Simple colored logger for terminal output."""

    COLORS = {
        "reset": "\033[0m",
        "bold": "\033[1m",
        "red": "\033[91m",
        "green": "\033[92m",
        "yellow": "\033[93m",
        "blue": "\033[94m",
        "magenta": "\033[95m",
        "cyan": "\033[96m",
        "white": "\033[97m",
        "dim": "\033[2m",
    }

    def __init__(self, name: str = "depguard"):
        self.name = name
        self._color_enabled = self._detect_color_support()

    def _detect_color_support(self) -> bool:
        """Detect if terminal supports color output."""
        if os.environ.get("NO_COLOR"):
            return False
        if os.environ.get("TERM", "").lower() in ("dumb", "unknown"):
            return False
        if not sys.stdout.isatty() and not sys.stderr.isatty():
            return False
        return True

    def _colorize(self, text: str, color: str) -> str:
        """Apply color to text if supported."""
        if not self._color_enabled:
            return text
        return f"{self.COLORS.get(color, '')}{text}{self.COLORS['reset']}"

    def _format_msg(self, level: str, color: str, msg: str) -> str:
        """Format a log message."""
        timestamp = self._colorize(
            __import__("datetime").datetime.now().strftime("%H:%M:%S"), "dim"
        )
        level_str = self._colorize(f"[{level:>7}]", color)
        name_str = self._colorize(f" {self.name}", "cyan")
        return f"{timestamp} {level_str}{name_str}  {msg}"

    def info(self, msg: str):
        print(self._format_msg("INFO", "blue", msg))

    def success(self, msg: str):
        print(self._format_msg("OK", "green", msg))

    def warning(self, msg: str):
        print(self._format_msg("WARN", "yellow", msg), file=sys.stderr)

    def error(self, msg: str):
        print(self._format_msg("ERROR", "red", msg), file=sys.stderr)

    def debug(self, msg: str):
        if os.environ.get("DEPGUARD_DEBUG"):
            print(self._format_msg("DEBUG", "dim", msg), file=sys.stderr)


_loggers = {}


def get_logger(name: str = "depguard") -> ColorLogger:
    """Get or create a named logger instance."""
    if name not in _loggers:
        _loggers[name] = ColorLogger(name)
    return _loggers[name]
