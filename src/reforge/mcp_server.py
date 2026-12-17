"""Minimal MCP (Model Context Protocol) stdio server.

Exposes ReForge triage to coding agents, so an agent can ask
"what is this file/app/website?" and get an evidence report back.
Implemented with the standard library only: newline-delimited
JSON-RPC 2.0 over stdin/stdout.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .analyze import analyze_target
from .web import analyze_url

TOOLS = [
    {
        "name": "analyze_target",
        "description": (
            "Static triage of a local file or app directory: type, hashes, "
            "entropy, strings, format details (ELF/PE/APK/ZIP), findings "
            "with evidence, limitations and next questions. "
            "Use only on software you own or are authorized to examine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Local file or directory path"}
            },
            "required": ["path"],
        },
    },
    {
        "name": "analyze_url",
        "description": (
            "Triage a website's initial HTML: title, headers, technology "
            "hints, script bundles, forms. JavaScript is not executed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "http(s) URL to triage"}
            },
            "required": ["url"],
        },
    },
]


def handle_request(request: dict) -> dict | None:
    method = request.get("method", "")
    request_id = request.get("id")
    if method.startswith("notifications/"):
        return None

    def result(payload: dict) -> dict:
        return {"jsonrpc": "2.0", "id": request_id, "result": payload}

    def error(code: int, message: str) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }

    if method == "initialize":
        return result({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "reforge", "version": __version__},
        })
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": TOOLS})
    if method == "tools/call":
        params = request.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        try:
            if name == "analyze_target":
                report = analyze_target(arguments["path"])
            elif name == "analyze_url":
                report = analyze_url(arguments["url"])
            else:
                return error(-32602, f"Unknown tool: {name}")
        except Exception as exc:  # report as tool error, keep server alive
            return result({
                "content": [{"type": "text", "text": f"Error: {exc}"}],
                "isError": True,
            })
        return result({
            "content": [
                {"type": "text", "text": json.dumps(report, indent=2)}
            ],
            "isError": False,
        })
    return error(-32601, f"Method not found: {method}")


def serve() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle_request(request)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0
