"""Stdio MCP 2026 JSON-RPC 2.0 server for Brain Behind the Brain."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from .engine import BrainWatchEngine, run_demo_scenario
from .policy import ActionIntent, CapabilityPolicy, PolicyMode, sha256_bytes
from .storage import AuditStore


class BrainWatchMCPServer:
    """Newline-delimited JSON-RPC 2.0 server exposing BrainWatch tools over stdio."""

    def __init__(self, workspace_root: str | Path = ".", db_path: str | Path = ":memory:") -> None:
        self.workspace_root = str(Path(workspace_root).resolve())
        self.db_path = str(db_path)
        self.policy = CapabilityPolicy.default_for_workspace(self.workspace_root, mode=PolicyMode.SCOPED_WRITE)
        self.store = AuditStore(db_path=self.db_path)
        self.engine = BrainWatchEngine(self.policy, self.store)

    def tools_schema(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "brainwatch_check",
                "description": "Evaluate an agent ActionIntent through the deny-by-default capability Bouncer.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "actor": {"type": "string"},
                        "action": {"type": "string"},
                        "target": {"type": "string"},
                        "params": {"type": "object"},
                    },
                    "required": ["actor", "action", "target"],
                },
            },
            {
                "name": "brainwatch_approve",
                "description": "Issue an HMAC-SHA256 digest-bound CapabilityToken for an allowed intent.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "actor": {"type": "string"},
                        "action": {"type": "string"},
                        "target": {"type": "string"},
                        "payload": {"type": "string"},
                        "approver": {"type": "string"},
                    },
                    "required": ["actor", "action", "target", "payload"],
                },
            },
            {
                "name": "brainwatch_reconcile",
                "description": "Verify post-execution filesystem receipt against expected SHA-256 post-condition.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string"},
                        "target": {"type": "string"},
                        "expected_sha256": {"type": "string"},
                    },
                    "required": ["action", "target", "expected_sha256"],
                },
            },
            {
                "name": "brainwatch_audit",
                "description": "Verify hash-chain integrity and return the current Trust-Boundary Audit Dossier.",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "brainwatch_pause",
                "description": "Trip/pause or resume the BrainWatch circuit breaker.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "resume": {"type": "boolean"},
                        "reason": {"type": "string"},
                    },
                },
            },
            {
                "name": "brainwatch_demo",
                "description": "Run the deterministic 4-step trust-boundary demonstration scenario.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "seed": {"type": "integer"},
                        "dry_run": {"type": "boolean"},
                    },
                },
            },
        ]

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2026-03-26",
                    "serverInfo": {"name": "brainwatch", "version": "0.1.0"},
                    "capabilities": {"tools": {}, "resources": {}},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.tools_schema()}}

        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {
                            "uri": "brainwatch://policy/active",
                            "name": "Active Capability Policy",
                            "mimeType": "application/json",
                        }
                    ]
                },
            }

        if method == "resources/read":
            uri = params.get("uri", "")
            if uri == "brainwatch://policy/active":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": json.dumps(self.policy.to_dict(), indent=2),
                            }
                        ]
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
            }

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                result_obj = self._call_tool(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result_obj, indent=2, sort_keys=True)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "brainwatch_check":
            intent = ActionIntent(
                intent_id="mcp-check",
                actor=str(args["actor"]),
                action=str(args["action"]),
                target=str(args["target"]),
                params=dict(args.get("params") or {}),
            )
            return self.engine.check(intent).to_dict()

        if name == "brainwatch_approve":
            payload_bytes = str(args["payload"]).encode("utf-8")
            intent = ActionIntent(
                intent_id="mcp-approve",
                actor=str(args["actor"]),
                action=str(args["action"]),
                target=str(args["target"]),
                payload_sha256=sha256_bytes(payload_bytes),
            )
            tok = self.engine.approve(intent, approver=str(args.get("approver", "human-supervisor")))
            return tok.to_dict()

        if name == "brainwatch_reconcile":
            intent = ActionIntent(
                intent_id="mcp-reconcile",
                actor="mcp-client",
                action=str(args["action"]),
                target=str(args["target"]),
                expected_postcondition={"expected_sha256": str(args["expected_sha256"]), "target_exists": True},
            )
            return self.engine.reconcile(intent).to_dict()

        if name == "brainwatch_audit":
            return self.engine.build_dossier().to_dict()

        if name == "brainwatch_pause":
            if args.get("resume"):
                return self.engine.resume(str(args.get("reason", "MCP resume"))).to_dict()
            return self.engine.pause(str(args.get("reason", "MCP pause"))).to_dict()

        if name == "brainwatch_demo":
            dossier = run_demo_scenario(
                seed=int(args.get("seed", 42)),
                dry_run=bool(args.get("dry_run", False)),
            )
            return dossier.to_dict()

        raise ValueError(f"Unknown tool: {name}")

    def serve(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out.write(json.dumps(err_resp) + "\n")
                out.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()
        self.store.close()
        return 0
