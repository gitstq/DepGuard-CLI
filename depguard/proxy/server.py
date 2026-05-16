#!/usr/bin/env python3
"""
Intercepting proxy server - Transparently intercepts package manager requests.
Zero external dependencies, pure Python http.server.
"""

import json
import os
import sys
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from socketserver import ThreadingMixIn
import urllib.parse

from depguard.utils.logger import get_logger
from depguard.utils.config import get_config, get_data_dir
from depguard.scanners.age_checker import check_package_age
from depguard.scanners.threat_db import check_threat_database
from depguard.scanners.permission_checker import check_permission_risk
from depguard.scanners.name_checker import check_name_similarity

logger = get_logger(__name__)

# Track intercepted requests
_intercept_log = []
_stats = {
    "total_requests": 0,
    "blocked": 0,
    "allowed": 0,
    "warnings": 0,
}


class InterceptHandler(BaseHTTPRequestHandler):
    """HTTP request handler that intercepts package manager requests."""

    def do_GET(self):
        self._handle_request()

    def do_HEAD(self):
        self._handle_request()

    def do_POST(self):
        self._handle_request()

    def _handle_request(self):
        """Handle incoming request with security check."""
        global _stats

        parsed = urllib.parse.urlparse(self.path)
        host = self.headers.get("Host", "")

        _stats["total_requests"] += 1

        # Determine if this is a package registry request
        registry_type = self._detect_registry(host, parsed.path)

        if registry_type:
            package_name = self._extract_package_name(registry_type, parsed.path)
            if package_name:
                self._scan_and_proxy(registry_type, package_name)
                return

        # Non-package request: proxy directly
        self._proxy_request(host, parsed.path)

    def _detect_registry(self, host: str, path: str) -> str:
        """Detect if the request is for a package registry."""
        config = get_config()
        npm_registry = config.get("registries", {}).get("npm", "registry.npmjs.org")
        pypi_registry = config.get("registries", {}).get("pypi", "pypi.org")

        if npm_registry in host or "registry.npmjs.org" in host:
            return "npm"
        if pypi_registry in host or "pypi.org" in host:
            return "pypi"
        return ""

    def _extract_package_name(self, registry: str, path: str) -> str:
        """Extract package name from request path."""
        if registry == "npm":
            # /package_name or /package_name/-/package_name-version.tgz
            parts = path.strip("/").split("/")
            if parts:
                return parts[0].replace("@", "").split("/")[0]
        elif registry == "pypi":
            # /pypi/package_name/json or /simple/package_name/
            parts = path.strip("/").split("/")
            if "pypi" in parts:
                idx = parts.index("pypi")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
            elif "simple" in parts:
                idx = parts.index("simple")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
        return ""

    def _scan_and_proxy(self, registry: str, package_name: str):
        """Scan package and proxy request based on result."""
        global _stats

        # Quick scan (lightweight checks only for proxy mode)
        is_threat = check_threat_database(package_name, registry).get("is_malicious", False)
        is_typosquat = check_name_similarity(package_name, registry).get("is_suspicious", False)

        if is_threat:
            _stats["blocked"] += 1
            self._send_block_response(package_name, "Known malicious package detected")
            return

        if is_typosquat:
            _stats["warnings"] += 1
            similar = check_name_similarity(package_name, registry).get("similar_to", "unknown")
            logger.warning(f"⚠️ Possible typosquatting: '{package_name}' similar to '{similar}'")

        _stats["allowed"] += 1
        self._proxy_request(self.headers.get("Host", ""), self.path)

    def _proxy_request(self, host: str, path: str):
        """Proxy the request to the upstream server."""
        config = get_config()

        # Determine upstream URL
        if "registry.npmjs.org" in host:
            upstream = config.get("registries", {}).get("npm", "https://registry.npmjs.org")
        elif "pypi.org" in host:
            upstream = config.get("registries", {}).get("pypi", "https://pypi.org")
        else:
            upstream = f"https://{host}"

        url = f"{upstream}{path}"

        try:
            # Read request body if POST
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length) if content_length > 0 else None

            # Build proxy request
            req = Request(url, data=body, method=self.command)
            for key, value in self.headers.items():
                if key.lower() not in ("host", "connection", "transfer-encoding"):
                    req.add_header(key, value)

            with urlopen(req, timeout=30) as resp:
                response_body = resp.read()
                self.send_response(resp.status)
                for key, value in resp.getheaders():
                    if key.lower() not in ("transfer-encoding", "connection"):
                        self.send_header(key, value)
                self.end_headers()
                self.wfile.write(response_body)
        except HTTPError as e:
            self.send_error(e.code, e.reason)
        except Exception as e:
            self.send_error(502, f"Proxy error: {str(e)}")

    def _send_block_response(self, package_name: str, reason: str):
        """Send a block response for malicious packages."""
        response = json.dumps({
            "error": "BLOCKED_BY_DEPGUARD",
            "package": package_name,
            "reason": reason,
            "message": f"🚨 DepGuard blocked installation of '{package_name}': {reason}",
        }).encode("utf-8")

        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

        logger.error(f"🚨 BLOCKED: {package_name} - {reason}")

    def log_message(self, format, *args):
        """Override to use our logger."""
        logger.debug(f"{self.address_string()} - {format % args}")


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Threaded HTTP server for handling multiple connections."""
    daemon_threads = True
    allow_reuse_address = True


def start_proxy(args: list):
    """Start the intercepting proxy server."""
    config = get_config()
    port = 8734
    host = "127.0.0.1"

    for i, arg in enumerate(args):
        if arg == "--port" and i + 1 < len(args):
            port = int(args[i + 1])
        elif arg == "--host" and i + 1 < len(args):
            host = args[i + 1]

    print(f"\n{'='*60}")
    print(f"🛡️  DepGuard Intercepting Proxy")
    print(f"{'='*60}")
    print(f"🌐 Listening on: http://{host}:{port}")
    print(f"📦 Intercepting: npm, PyPI")
    print(f"{'='*60}")
    print()
    print("⚠️  Configure your package manager to use this proxy:")
    print(f"   npm:  npm config set proxy http://{host}:{port}")
    print(f"   npm:  npm config set https-proxy http://{host}:{port}")
    print(f"   pip:  pip install --proxy http://{host}:{port} <package>")
    print()
    print("Press Ctrl+C to stop the proxy server.")
    print(f"{'='*60}\n")

    server = ThreadedHTTPServer((host, port), InterceptHandler)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n\n🛑 Proxy server stopped.")
        print(f"\n📊 Session Statistics:")
        print(f"   Total Requests: {_stats['total_requests']}")
        print(f"   ✅ Allowed:     {_stats['allowed']}")
        print(f"   🚨 Blocked:     {_stats['blocked']}")
        print(f"   ⚠️  Warnings:    {_stats['warnings']}")
        print()
        server.server_close()
