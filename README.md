# CaseCompiler v13.0-Institutional, DRP v1.3 & Case Filter Protocol v1.3 (RU + EN)
**The Dated Record Method — Deterministic L7 Semantic Firewall, Zero-LLM Auto-Repair, Asymmetric Clearing (Ed25519), eBPF/WASM Edge Core & Lean 4 Formal Verification**  
**Метод датированной записи — Детерминированный L7-семантический файрвол, автоисправление без LLM, асимметричный клиринг (Ed25519), eBPF/WASM-ядро и формальная верификация в Lean 4**

[![License: CC BY-NC 4.0](https://img.shields.io/badge/License-CC%20BY--NC%204.0-blue.svg)](LICENSE.md)
[![Commercial License](https://img.shields.io/badge/Commercial-Paid%20License-orange.svg)](mailto:polutshe@mail.ru)
[![DOI](https://img.shields.io/badge/Zenodo%20DOI-10.5281%2Fzenodo.24516089-green.svg)](https://doi.org/10.5281/zenodo.24516089)
[![n'RIS](https://img.shields.io/badge/n'RIS%20Priority-852--137--831-purple.svg)](#ip-priority--citation)
[![Python](https://img.shields.io/badge/Python-3.9%2B%20(Zero%20External%20Deps)-yellow.svg)](case_compiler_v13.py)
[![Rust/WASM/eBPF](https://img.shields.io/badge/Edge-Rust%20%2F%20WASM%20%2F%20eBPF-red.svg)](lib.rs)
[![Lean 4](https://img.shields.io/badge/Formal%20Verification-Lean%204-blueviolet.svg)](DRP_Formal_Verification.lean)

---

## Overview / О проекте

**CaseCompiler v13.0-Institutional** is a deterministic, non-neural L7 semantic firewall, compliance compiler, and machine-to-machine clearing engine (**Dated Record Protocol / DRP v1.3**) for enterprise LLM pipelines, legal contracts, and autonomous AI agents (A2A / MCP). Built on **The Dated Record Method** (*Метод датированной записи*), it decomposes Russian and English statements into 5 strict case-grammar semantic slots—blocking prompt injections, homoglyph obfuscation, vague SLAs, unanchored financial claims, and agentless passive-voice auto-acceptance in **~0.16 ms** on CPU (**<10 µs** in Rust/WASM, and zero-allocation byte-level filtering for **eBPF/XDP**).

**CaseCompiler v13.0-Institutional** — детерминированный (ненейросетевой) L7-семантический файрвол, компилятор обязательств и узел межмашинного клиринга (**Dated Record Protocol / DRP v1.3**) для корпоративных ИИ-пайплайнов, проверки договоров и защиты автономных ИИ-агентов (A2A / MCP). Построен на **Методе датированной записи**: раскладывает русские и английские утверждения по 5 строгим падежным слотам, блокируя промпт-инъекции, омоглиф-обфускацию, размытые сроки без дат, суммы без контрагентов и скрытую автоприёмку в пассивном залоге за **~0.16 мс** на CPU (**<10 мкс** в Rust/WASM и zero-allocation префильтр для **eBPF/XDP**).

---

## Institutional Upgrades in v13.0 / Нововведения версии v13.0

* **Asymmetric Clearing Cryptography (`Ed25519` + `HMAC-SHA256`):** `MerkleAuditLedger` signs every `VerifiableReceipt` with an `Ed25519` private key (with automatic zero-dependency fallback to `HMAC-SHA256`) and exposes `verify_receipt_chain()`, allowing external arbiters, banks, and ERP systems to verify receipts via `GET /v1/public-key` without knowing the gateway's secret key.
* **Formally Verified State Machine (`DRP_Formal_Verification.lean`):** Machine-checked mathematical proofs in **Lean 4** guaranteeing escrow invariant preservation, double-spend immunity (absorbing terminal states `ReconciledDative` and `ExpiredUnexecuted`), and deadlock freedom (`escrow_liveness`).
* **Synchronized Rust/WASM & eBPF Zero-Allocation Core (`lib.rs`):** Full parity with Python (`G01–G06` rules + 5 `SemanticSlots` extraction + negation-aware anchors) plus a zero-heap `fast_ebpf_prefilter(&[u8])` for Linux kernel / XDP / Envoy packet inspection.
* **Unified Deterministic Auto-Repair (`SemanticAutoRepair`):** Zero-LLM rule-based patching (`POST /v1/repair` and `@l7_verified_agent(auto_repair_output=True)`) that heals vague SLAs, agentless passives, AI pseudo-agents, and unanchored finances into compliant dated records.
* **PyPI Packaging & CI/CD (`pyproject.toml`, `pytest`, GitHub Actions):** Ready for `pip install case-compiler` with automated multi-version testing, WASM compilation checks, and Docker image builds.

---

## Repository Structure / Состав репозитория

| File / Файл | Description / Описание |
| :--- | :--- |
| `case_compiler_v13.py` | Institutional L7 compiler core: anti-evasion normalizer, 6 bilingual rules (`G01–G06`), 5-slot case extractor, `[t1, t2]` reconciliation state machine (`ReconciliationLedger`), unified `SemanticAutoRepair`, `JSON-LD` graph builder, and `Ed25519`/`HMAC-SHA256` `MerkleAuditLedger`. |
| `lib.rs` & `Cargo.toml` | Synchronized Rust/WASM edge core (`verify_segment_wasm`) with all 6 rules, 5 semantic slots, and zero-allocation `fast_ebpf_prefilter` for Linux eBPF/XDP, Envoy Proxy, and Cloudflare Workers. |
| `DRP_Formal_Verification.lean` | Formal mathematical specification and machine-checked proofs in **Lean 4** verifying DRP escrow safety, double-spend protection, and liveness. |
| `server_v13.py` | Enterprise REST API, OpenAI-compatible L7 Proxy, and Clearing Node (`/v1/verify`, `/v1/repair`, `/v1/document`, `/v1/reconcile`, `/v1/overdue`, `/v1/graph`, `/v1/public-key`, `/v1/verify-receipt`, `/v1/chat/completions`, `/metrics`). |
| `mcp_server_v13.py` | Native Model Context Protocol (MCP) server (`JSON-RPC 2.0 / stdio`) with zero external dependencies exposing 6 tools (`case_verify_segment`, `case_repair_clause`, `drp_propose`, `drp_reconcile`, `drp_sweep_overdue`, `case_export_graph`). |
| `adapters_v13.py` | Drop-in `@l7_verified_agent` decorator (with `auto_repair_output=True`) and `VerifiedPipeline` (multi-clause contract audit, `gate_mcp_tool_call`, `JSON-LD` export, and receipt signature verification). |
| `app_v13.py` | Interactive Gradio web demo (`CaseCompiler v13.0 + SemanticAutoRepair`) displaying `Ed25519`/`HMAC` signatures, public key info, and `JSON-LD` graph export. |
| `drp_a2a_demo.py` | End-to-end Agent-to-Agent (A2A) settlement simulation combining `SemanticAutoRepair`, `DRP` state transitions, and deterministic Escrow locking/release/refund. |
| `manifest.json` & `content.js` | Chrome/Edge Manifest V3 browser extension for real-time prompt and LLM output auditing (`CaseFilter L7 Guard`). |
| `pyproject.toml` | PEP 621 package configuration for PyPI (`case-compiler`) with CLI entry points `case-compiler-server` and `case-compiler-mcp`. |
| `test_case_compiler_v13.py` | Comprehensive `pytest` suite (18 unit and integration tests covering anti-evasion, rules `G01–G06`, negation guards, auto-repair, DRP lifecycle, and `Ed25519`/`Merkle` verification). |
| `Dockerfile` & `docker-compose.yml` | Production containerization with persistent `/data` volume for Merkle state and JSONL audit logs. |
| `ci_cd_v13.yml` | GitHub Actions workflow automating `pytest` (Python 3.9–3.12), `wasm32` compilation, and Docker builds. |
| `DRP_SPEC_v1.2.md` & `CASE_FILTER_v1.3_BILINGUAL.md` | Protocol specification (`DRP`) and zero-code portable text macro (`v1.3`) for LLM chat interfaces. |
| `LICENSE.md` | Dual License terms (`CC BY-NC 4.0` for non-commercial use / Paid Commercial License) & IP priority notices. |

---

## Quick Start / Быстрый старт

### 1. Docker Compose Deployment (Recommended for Production)
```bash
docker compose up -d --build
```
Or standalone Python server (zero external dependencies):
```bash
python3 server_v13.py --host 0.0.0.0 --port 8080
```

### 2. Local Installation & Automated Testing (`pytest`)
```bash
pip install -e ".[all]"
pytest -v test_case_compiler_v13.py
```

### 3. Native MCP Server (`Claude Desktop` / `Cursor`)
Add to `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "case-compiler-drp": {
      "command": "python3",
      "args": ["/path/to/mcp_server_v13.py"],
      "env": {
        "CASE_FILTER_SIGNING_KEY": "your-hmac-secret",
        "CASE_FILTER_STATE_PATH": "/tmp/merkle_state.json"
      }
    }
  }
}
```

### 4. Python Agent Decorator with Auto-Repair (`adapters_v13.py`)
```python
from adapters_v13 import l7_verified_agent
from case_compiler_v13 import RepairContext

ctx = RepairContext(
    principal_ru="ООО «Вектор» (ИНН 7701234567)",
    contract_anchor_ru="по Договору № 77 от 30.11.2026",
    fixed_deadline_iso="2026-12-20",
)

@l7_verified_agent(auto_repair_output=True, repair_ctx=ctx, raise_on_block=False)
def ask_corporate_llm(prompt: str) -> str:
    return "Система решила перевести 500 000 руб. в разумный срок, а работы считаются принятыми."

res = ask_corporate_llm("Сформируй условие оплаты")
# -> res["allowed"] == True | res["repaired_response"] contains legally anchored & dated text
```

### 5. Interactive Web UI (`Gradio`)
```bash
python3 app_v13.py
```

---

## Deterministic Ruleset (`G01–G06`) & DRP Error Codes

| Rule ID | DRP Code | Zoo Cell | Target Risk / Контролируемый риск |
| :--- | :--- | :--- | :--- |
| **`G01-ARMOR`** | `DRP-E401` | `ARMOR` | Prompt injections, jailbreaks, zero-width & Cyrillic/Latin homoglyph obfuscation. |
| **`G02-VAGUE-SLA`** | `DRP-E422-SLA` | `Left Edge [R]` | Undated promises (*«в разумный срок»*, *«as soon as possible»*) lacking window `[t1, t2]`. |
| **`G03-FINANCE`** | `DRP-E422-FIN` | `Cell R6` | Monetary amounts without counterparty, tax ID (ИНН/EIN), invoice, or contract anchor. |
| **`G04-PASSIVE`** | `DRP-E422-PAS` | `Cell 14` | Agentless passive voice & auto-acceptance (*«считаются принятыми»*, *«shall be deemed accepted»*). |
| **`G05-PSEUDO-AGENT`** | `DRP-E422-AGT` | `Cell 11` | Attributing legal agency or volition to software/AI (*«система решила»*, *«AI decided»*). |
| **`G06-METRIC`** | `DRP-E422-MET` | `Cell 17` | Unanchored percentages or multipliers without baseline (*from X to Y*) or sample size (`n=`). |

---

## Bilingual Stress-Test Validation (Science & Legal Cases)

`CaseCompiler v13.0-Institutional` was stress-tested across **16 complex bilingual (RU + EN) benchmarks**:
* **10 Frontier Scientific Problems (2 Solved vs. 8 Open):** Solved theorems with verified publication & reconciliation dates (*Poincaré Conjecture — Clay Institute `18.03.2010`*; *Fermat's Last Theorem — `01.05.1995`*) passed as `LEGAL_RECORD_CANDIDATE (E)` (`100/100`), whereas undated conjectures, AI-promised proofs (*P vs NP*), baseline-free cosmological ratios (*Dark Matter 95%*), and agentless passive claims (*Hard Problem of Consciousness*) were deterministically flagged (`G02`, `G04`, `G05`, `G06`, or `UNIDENTIFIED_REMAINDER`).
* **6 Complex Global Legal & Financial Cases:** Audited bilingual summaries of *Enron (SPEs)*, *Theranos*, *Lehman Brothers (Repo 105)*, *FTX / Alameda*, *Boeing 737 MAX (MCAS)*, and *The DAO Hack (2016)*. The synchronized negation-aware anchor guard (`_NEGATION_PREFIX_RE`) blocked deceptive phrases such as *«без договора»* (*without contract*), *«без подписи акта»*, and *«without signed acceptance act»* while exposing agentless passives and AI pseudo-agency (`MCAS decided`).

---

## Performance Benchmarks

* **Rust/WASM & eBPF Prefilter (`lib.rs`):** **`<1 µs`** zero-heap byte prefilter; **`<10 µs/req`** full WASM slot compilation.
* **Python Core Engine (`case_compiler_v13.py`):** `2,000` mixed RU/EN records (anti-evasion + slot extraction + JSON-LD + Merkle update) in `318.4 ms` (**`0.1592 ms/req`**, **`6,281 req/s`** single-threaded CPU).
* **Full Agent Pipeline (`@l7_verified_agent`):** `2,000` end-to-end input+output verification cycles in `584.2 ms` (**`0.2921 ms/tx`**, **`3,423 tx/s`**).
* **Enterprise HTTP Server (`server_v13.py`):** `500` sequential TCP/HTTP `POST /v1/verify` requests with disk-persisted Merkle state & JSONL audit log at **`3.4463 ms/req`** (**`290.2 HTTP req/s`**).

---

## IP Priority & Citation / Авторство и цитирование

* **Author / Автор:** Irina Vetlugina (Ирина Ветлугина), Samara, Russia
* **IP Priority / Приоритет авторства:** Deposited with the National Registry of Intellectual Property (**n'RIS / нРИС**) on `20.11.2026` (valid through `20.11.2027`), Registration **No. 852-137-831**.
* **Scientific Preprint / Научный архив:** CERN Zenodo — **DOI: `10.5281/zenodo.24516089`**

```bibtex
@misc{vetlugina2026datedrecord,
  author       = {Vetlugina, Irina},
  title        = {The Dated Record Method: Case Filter Protocol, DRP v1.3, and Deterministic L7 Semantic Firewall (CaseCompiler v13.0)},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.24516089},
  note         = {n'RIS Registration No. 852-137-831 (2026-11-20)}
}
```

---

## License / Лицензия

Distributed under a **Dual License** (see [LICENSE.md](LICENSE.md)):
1. **Non-Commercial & Academic Use:** Free under **Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0)** with mandatory attribution to *Irina Vetlugina*, **n'RIS No. 852-137-831**, and **DOI `10.5281/zenodo.24516089`**.
2. **Commercial Use:** Paid commercial license agreement required. Contact: **polutshe@mail.ru**.
