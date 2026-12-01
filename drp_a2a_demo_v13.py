#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
End-to-End Agent-to-Agent (A2A) & MCP Machine-to-Machine Settlement Demo (v13.0-Institutional)
Powered by CaseCompiler v13.0-Institutional, SemanticAutoRepair, Ed25519/HMAC Clearing,
and Dated Record Protocol (DRP v1.3)

Author & IP Owner: Irina Vetlugina (Samara, Russia)
IP Priority: n'RIS Registration No. 852-137-831 (2026-11-20) | DOI: 10.5281/zenodo.24516089
Dual License: CC BY-NC 4.0 (Free for Non-Commercial) / Paid Commercial (polutshe@mail.ru)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Any

from case_compiler_v13 import CaseCompilerV13, SemanticAutoRepair, RepairContext


@dataclass
class EscrowAccount:
    """Simulated deterministic escrow vault controlled by DRP v1.3 state transitions."""
    balances: Dict[str, float] = field(default_factory=dict)
    locked_deals: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def lock_funds(self, forecast_id: str, buyer: str, seller: str, amount: float, currency: str) -> Dict[str, Any]:
        if self.balances.get(buyer, 0.0) < amount:
            raise ValueError(f"Insufficient funds for {buyer}")
        self.balances[buyer] -= amount
        deal = {
            "forecast_id": forecast_id,
            "buyer": buyer,
            "seller": seller,
            "amount": amount,
            "currency": currency,
            "status": "LOCKED_IN_ESCROW",
        }
        self.locked_deals[forecast_id] = deal
        return deal

    def release_to_seller(self, forecast_id: str, act_receipt_id: str) -> Dict[str, Any]:
        deal = self.locked_deals[forecast_id]
        if deal["status"] != "LOCKED_IN_ESCROW":
            raise RuntimeError(f"Cannot release deal in state {deal['status']}")
        seller = deal["seller"]
        self.balances[seller] = self.balances.get(seller, 0.0) + deal["amount"]
        deal["status"] = "RELEASED_TO_SELLER"
        deal["act_receipt_id"] = act_receipt_id
        return deal

    def refund_to_buyer(self, forecast_id: str) -> Dict[str, Any]:
        deal = self.locked_deals[forecast_id]
        if deal["status"] != "LOCKED_IN_ESCROW":
            raise RuntimeError(f"Cannot refund deal in state {deal['status']}")
        buyer = deal["buyer"]
        self.balances[buyer] = self.balances.get(buyer, 0.0) + deal["amount"]
        deal["status"] = "REFUNDED_EXPIRED"
        return deal


def run_drp_a2a_simulation() -> None:
    print("=================================================================")
    print("  DRP v1.3 (Dated Record Protocol) — A2A / MCP Settlement Demo   ")
    print("  CaseCompiler v13.0-Institutional + SemanticAutoRepair + Escrow ")
    print("=================================================================\n")

    compiler = CaseCompilerV13(signing_secret="DRP_DEMO_SECRET_2026")
    repairer = SemanticAutoRepair(compiler=compiler)
    escrow = EscrowAccount(balances={"INN:7709876543": 5_000_000.0, "INN:7701234567": 200_000.0})

    print(f"[Crypto Engine] Signature Scheme: {compiler.ledger.signature_scheme}")
    if compiler.ledger.public_key_hex:
        print(f"[Crypto Engine] Ed25519 Public Key: {compiler.ledger.public_key_hex[:32]}...")
    print()

    # -------------------------------------------------------------------------
    # SCENARIO 1: Toxic LLM Offer -> Auto-Heal -> DRP Proposal -> Escrow -> Act
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 1] Toxic Offer -> Semantic Auto-Repair -> Escrow Settlement ---")

    raw_llm_offer = (
        "Система решила поставить 10 GPU-нод за 1 500 000 руб. в разумный срок, "
        "после загрузки на склад работы считаются принятыми."
    )
    print(f"1. Raw Seller Agent Offer (Toxic):\n   {raw_llm_offer}\n")

    ctx = RepairContext(
        principal_name="ООО «Вектор» (ИНН 7701234567)",
        counterparty_name="ООО «ТехноПром» (ИНН 7709876543)",
        contract_ref="Договору № 77",
        default_deadline="2026-12-15",
    )
    repair_res = repairer.verify_and_repair(raw_llm_offer, ctx=ctx, lang="ru")
    print(f"2. Initial Compilation Verdict: {repair_res.initial_verdict}")
    print(f"   Applied Semantic Patches: {repair_res.applied_patches}")
    print(f"   Healed Offer Text:\n   {repair_res.repaired_text}\n")

    # Register healed commitment in DRP state machine
    propose_rec = compiler.verify_segment(repair_res.repaired_text, lang="ru").to_dict()
    fc_id_1 = propose_rec["forecast_id"]
    is_sig_valid = compiler.ledger.verify_receipt_signature(propose_rec)
    print(f"3. DRP Proposal Registered: forecast_id={fc_id_1} | verdict={propose_rec['verdict']}")
    print(f"   Signature ({propose_rec['signature_scheme']}): {propose_rec['signature'][:24]}... [Valid={is_sig_valid}]\n")

    # Buyer Agent verifies receipt and locks funds in Escrow
    deal_1 = escrow.lock_funds(
        forecast_id=fc_id_1,
        buyer="INN:7709876543",
        seller="INN:7701234567",
        amount=1_500_000.0,
        currency="RUB",
    )
    print(f"4. Buyer Escrow Locked: {deal_1['amount']:,.0f} {deal_1['currency']} -> {deal_1['status']}")
    print(f"   Balances: Buyer={escrow.balances['INN:7709876543']:,.0f} | Seller={escrow.balances['INN:7701234567']:,.0f}\n")

    # Seller delivers hardware before t2 (2026-12-15) and submits closing Act (E)
    closing_act_text = (
        "Акт № 14 от 2026-12-10: ООО «Вектор» (ИНН 7701234567) поставило 10 GPU-нод, "
        "услуги приняты заказчиком ООО «ТехноПром» (ИНН 7709876543) по Договору № 77."
    )
    act_rec = compiler.verify_segment(closing_act_text, lang="ru").to_dict()
    assert act_rec["allowed"], f"Closing act rejected: {act_rec['verdict']}"

    reconciled_entry = compiler.reconciliation.reconcile(
        forecast_id=fc_id_1,
        closing_act_receipt=act_rec["receipt_id"],
        matched=True,
    )
    released_deal = escrow.release_to_seller(fc_id_1, act_rec["receipt_id"])
    print(f"5. Closing Act Reconciled (Ê = E): {fc_id_1} -> {reconciled_entry.status}")
    print(f"   Escrow State: {released_deal['status']} (Act Receipt: {act_rec['receipt_id']})")
    print(f"   Final Balances: Buyer={escrow.balances['INN:7709876543']:,.0f} | Seller={escrow.balances['INN:7701234567']:,.0f}\n")

    # -------------------------------------------------------------------------
    # SCENARIO 2: Missed Deadline (t > t2) -> Automatic DRP Sweep & Escrow Refund
    # -------------------------------------------------------------------------
    print("--- [SCENARIO 2] Missed Deadline (t > t2) -> DRP Sweep & Auto-Refund ---")

    second_offer = (
        "ООО «Вектор» (ИНН 7701234567) обязуется выполнить аудит кластера для "
        "ООО «ТехноПром» (ИНН 7709876543) по Договору № 88 за 400 000 руб. в срок до 2026-11-25."
    )
    rec_2 = compiler.verify_segment(second_offer, lang="ru").to_dict()
    fc_id_2 = rec_2["forecast_id"]
    escrow.lock_funds(
        forecast_id=fc_id_2,
        buyer="INN:7709876543",
        seller="INN:7701234567",
        amount=400_000.0,
        currency="RUB",
    )
    print(f"1. Second Deal Registered & Locked: {fc_id_2} (deadline=2026-11-25, amount=400,000 RUB)")

    # Time advances to 2026-11-30 with no closing act submitted
    overdue_list = compiler.reconciliation.check_overdue("2026-11-30")
    for entry in overdue_list:
        refunded = escrow.refund_to_buyer(entry.forecast_id)
        print(f"2. Overdue Sweep at 2026-11-30: {entry.forecast_id} -> {entry.status}")
        print(f"   Escrow Auto-Refund: {refunded['status']} | Buyer Balance={escrow.balances['INN:7709876543']:,.0f} RUB\n")

    # -------------------------------------------------------------------------
    # SCENARIO 3: Export Verifiable JSON-LD Semantic Settlement Graph
    # -------------------------------------------------------------------------
    graph = compiler.graph.export_jsonld()
    print("--- [SCENARIO 3] JSON-LD Semantic Settlement Graph Summary ---")
    print(f"   IP Registry Anchor : {graph['@context']['DatedRecordMethod']}")
    print(f"   Total Graph Nodes  : {graph['node_count']}")
    print(f"   Final Merkle Root  : {compiler.ledger.root}")


if __name__ == "__main__":
    run_drp_a2a_simulation()
