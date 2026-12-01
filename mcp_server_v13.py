#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Native MCP (Model Context Protocol) Server for CaseCompiler v13.0-Institutional (RU + EN)
Implements JSON-RPC 2.0 over stdio with zero external dependencies.
Provides deterministic L7 semantic auditing, Zero-LLM SemanticAutoRepair, DRP v1.3 escrow lifecycle tools,
and JSON-LD graph export for Claude Desktop, Cursor, LangGraph, and autonomous A2A agents.

Author & IP Owner: Irina Vetlugina (Samara, Russia)
IP Priority: n'RIS Registration No. 852-137-831 (2026-11-20) | DOI: 10.5281/zenodo.24516089
Dual License: CC BY-NC 4.0 (Free for Non-Commercial) / Paid Commercial (polutshe@mail.ru)
"""

from __future__ import annotations

import os
import sys
import json
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from case_compiler_v13 import CaseCompilerV13, SemanticAutoRepair, RepairContext

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "case-compiler-mcp-server",
    "version": "13.0.0-institutional",
}

STATE_PATH = os.environ.get("CASE_FILTER_STATE_PATH", "").strip() or None
SIGNING_SECRET = os.environ.get("CASE_FILTER_SIGNING_KEY", "").strip()
ED25519_PEM_PATH = os.environ.get("CASE_FILTER_ED25519_PEM", "").strip()

_ED25519_BYTES = None
if ED25519_PEM_PATH and os.path.exists(ED25519_PEM_PATH):
    with open(ED25519_PEM_PATH, "rb") as _pem_fh:
        _ED25519_BYTES = _pem_fh.read()

COMPILER = CaseCompilerV13(
    state_path=STATE_PATH,
    signing_secret=SIGNING_SECRET,
    ed25519_private_pem=_ED25519_BYTES,
)
REPAIRER = SemanticAutoRepair(compiler=COMPILER)

TOOLS_SCHEMA = [
    {
        "name": "case_verify_segment",
        "description": (
            "Deterministic L7 semantic verification (RU + EN). Normalizes anti-evasion obfuscation, "
            "blocks prompt injections, vague SLAs, unanchored finances, agentless passives, AI pseudo-agents, "
            "and returns an Ed25519/HMAC-signed Merkle receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Statement, prompt, or contract clause to verify."},
                "lang": {"type": "string", "enum": ["auto", "ru", "en"], "default": "auto"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "case_repair_clause",
        "description": (
            "Zero-LLM deterministic semantic auto-repair. Patches toxic contract clauses (vague SLAs, "
            "agentless passives, AI pseudo-agents, unanchored finances) into compliant dated records."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Toxic clause to heal."},
                "principal": {"type": "string", "description": "Legal entity principal name + INN/EIN."},
                "contract_anchor": {"type": "string", "description": "Contract or invoice reference."},
                "deadline_iso": {"type": "string", "description": "Explicit reconciliation deadline (YYYY-MM-DD)."},
                "lang": {"type": "string", "enum": ["auto", "ru", "en"], "default": "auto"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "drp_propose",
        "description": (
            "Register a Dated Record Protocol (DRP v1.3) machine-to-machine commitment Ê([t1, t2]) "
            "with a mandatory ISO deadline and cryptographically signed Merkle receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "statement": {
                    "type": "string",
                    "description": "Commitment text containing principal, contract/doc anchor, amount, and deadline (YYYY-MM-DD).",
                },
                "lang": {"type": "string", "enum": ["auto", "ru", "en"], "default": "auto"},
            },
            "required": ["statement"],
        },
    },
    {
        "name": "drp_reconcile",
        "description": (
            "Reconcile an open forecast Ê([t1, t2]) against an executed closing act E, "
            "transitioning the record into the Dative case (RECONCILED_DATIVE)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "forecast_id": {"type": "string", "description": "Forecast ID (e.g. FC-00001)."},
                "closing_act_text": {"type": "string", "description": "Executed act description with date/document anchor."},
                "matched": {"type": "boolean", "default": True},
            },
            "required": ["forecast_id", "closing_act_text"],
        },
    },
    {
        "name": "drp_sweep_overdue",
        "description": "Sweep open forecasts past their reconciliation deadline t2 and mark them EXPIRED_UNEXECUTED.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "reference_date_iso": {
                    "type": "string",
                    "description": "Reference date in YYYY-MM-DD format (defaults to current UTC date).",
                }
            },
        },
    },
    {
        "name": "case_export_graph",
        "description": "Export all verified acts and forecasts as a machine-readable JSON-LD Dated Record Graph.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _tool_result(payload: Dict[str, Any], is_error: bool = False) -> Dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, indent=2),
            }
        ],
        "isError": is_error,
    }


def handle_tool_call(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "case_verify_segment":
        text = str(args.get("text", ""))
        lang = str(args.get("lang", "auto"))
        receipt = COMPILER.verify_segment(text, lang=lang).to_dict()
        return _tool_result(receipt, is_error=not receipt["allowed"])

    if name == "case_repair_clause":
        text = str(args.get("text", ""))
        lang = str(args.get("lang", "auto"))
        principal = str(args.get("principal", "")).strip()
        anchor = str(args.get("contract_anchor", "")).strip()
        deadline = str(args.get("deadline_iso", "")).strip() or None
        ctx = RepairContext(
            principal_ru=principal or "ООО «Заказчик» (ИНН 7700000000)",
            principal_en=principal or "Client Corp. (EIN 00-0000000)",
            contract_anchor_ru=anchor or "по Договору № 1",
            contract_anchor_en=anchor or "under Contract #1",
            fixed_deadline_iso=deadline,
        )
        repaired = REPAIRER.verify_and_repair(text, repair_ctx=ctx, lang=lang).to_dict()
        ok = bool(repaired.get("repaired_receipt", {}).get("allowed"))
        return _tool_result(repaired, is_error=not ok)

    if name == "drp_propose":
        statement = str(args.get("statement", ""))
        lang = str(args.get("lang", "auto"))
        receipt = COMPILER.verify_segment(statement, lang=lang).to_dict()
        if not receipt["allowed"]:
            return _tool_result({"drp_status": "REJECTED", "receipt": receipt}, is_error=True)
        if not receipt.get("forecast_id"):
            return _tool_result(
                {
                    "drp_status": "MISSING_RECONCILIATION_WINDOW",
                    "error": "DRP commitment requires an explicit deadline (e.g., by YYYY-MM-DD / до ГГГГ-ММ-ДД).",
                    "receipt": receipt,
                },
                is_error=True,
            )
        return _tool_result(
            {
                "drp_status": "FORECAST_REGISTERED",
                "forecast_id": receipt["forecast_id"],
                "receipt": receipt,
            },
            is_error=False,
        )

    if name == "drp_reconcile":
        forecast_id = str(args.get("forecast_id", "")).strip()
        closing_act_text = str(args.get("closing_act_text", "")).strip()
        matched = bool(args.get("matched", True))
        act_rec = COMPILER.verify_segment(closing_act_text).to_dict()
        if not act_rec["allowed"]:
            return _tool_result({"drp_status": "ACT_REJECTED", "closing_act_receipt": act_rec}, is_error=True)
        try:
            entry = COMPILER.reconciliation.reconcile(
                forecast_id=forecast_id,
                closing_act_receipt=act_rec["receipt_id"],
                matched=matched,
            )
        except KeyError as exc:
            return _tool_result({"drp_status": "NOT_FOUND", "error": str(exc)}, is_error=True)
        except RuntimeError as exc:
            return _tool_result({"drp_status": "ALREADY_FINALIZED", "error": str(exc)}, is_error=True)
        return _tool_result(
            {
                "drp_status": "RECONCILED",
                "forecast": asdict(entry),
                "closing_act_receipt": act_rec,
            },
            is_error=False,
        )

    if name == "drp_sweep_overdue":
        ref_date = str(args.get("reference_date_iso", "")).strip()
        if not ref_date:
            ref_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        expired = [asdict(e) for e in COMPILER.reconciliation.check_overdue(ref_date)]
        return _tool_result(
            {
                "reference_date_iso": ref_date,
                "expired_count": len(expired),
                "expired_forecasts": expired,
            },
            is_error=False,
        )

    if name == "case_export_graph":
        return _tool_result(COMPILER.graph.export_jsonld(), is_error=False)

    return _tool_result({"error": f"Unknown tool: {name}"}, is_error=True)


def process_jsonrpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    msg_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if msg_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS_SCHEMA}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        tool_args = params.get("arguments") or {}
        result = handle_tool_call(tool_name, tool_args)
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "
")
            sys.stdout.flush()
            continue

        response = process_jsonrpc_message(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "
")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
