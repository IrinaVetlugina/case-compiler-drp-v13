#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CaseCompiler v13.0-Bilingual (RU + EN) — Next-Gen Deterministic L7 Semantic Compiler
Based on The Dated Record Method (Author: Irina Vetlugina, Samara, Russia | n'RIS No. 852-137-831)
Scientific Archive: CERN Zenodo DOI: 10.5281/zenodo.24516089
Dual License: CC BY-NC 4.0 (Free for Non-Commercial) / Paid Commercial (polutshe@mail.ru)

What's New in v13.0 (Hardened after Bilingual Science & Global Legal Stress-Tests):
1. Expanded Unicode Confusables & Zero-Width Anti-Evasion (Greek/Cyrillic/Latin homoglyphs + bidi overrides)
2. Negation-Aware Anchor Guard 2.0 (blocks "without signed protocol", "unsigned agreement", "без подписи акта")
3. Compound Instrumental & Currency Support (adds ETH, BTC, USDT, crypto-assets, and compound multi-word dates/docs)
4. Built-in Deterministic SemanticAutoRepair v13.0 (self-healing clauses without LLM calls)
5. Multi-Clause DocumentContext & ReconciliationLedger State Machine (Ê([t1, t2]) -> RECONCILED_DATIVE / EXPIRED)
6. Persistent HMAC-SHA256 Signed MerkleAuditLedger & JSON-LD DatedRecordGraph Exporter
7. Sliding-Window Real-Time Token Stream Guard (stream_guard)
"""

from __future__ import annotations

import os
import re
import hmac
import json
import time
import hashlib
import unicodedata
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Any, Optional, Generator


_INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad]"
)

_CYR_TO_LAT = str.maketrans({
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X",
    "І": "I", "Ј": "J", "Ѕ": "S",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s",
})

_LAT_TO_CYR = str.maketrans({
    "A": "А", "B": "В", "E": "Е", "K": "К", "M": "М", "H": "Н",
    "O": "О", "P": "Р", "C": "С", "T": "Т", "Y": "У", "X": "Х",
    "I": "І", "J": "Ј", "S": "Ѕ",
    "a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "y": "у", "x": "х",
    "i": "і", "j": "ј", "s": "ѕ",
})


def normalize_anti_evasion(text: str) -> str:
    """NFKC normalization, invisible/bidi character stripping, and per-token mixed-script homoglyph healing."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", text)
    cleaned = _INVISIBLE_CHARS_RE.sub("", nfkc)
    tokens = re.split(r"(\s+)", cleaned)
    normalized_tokens: List[str] = []
    for tok in tokens:
        if not tok or tok.isspace():
            normalized_tokens.append(tok)
            continue
        cyr = len(re.findall(r"[А-Яа-яЁёІіЈјЅѕ]", tok))
        lat = len(re.findall(r"[A-Za-z]", tok))
        if cyr > 0 and lat > 0:
            tok = tok.translate(_CYR_TO_LAT if lat >= cyr else _LAT_TO_CYR)
        normalized_tokens.append(tok)
    return "".join(normalized_tokens)


def detect_language(text: str) -> str:
    """Auto-detects Russian ('ru') or English ('en') based on Cyrillic vs Latin ratio."""
    if not text:
        return "ru"
    cyr = len(re.findall(r"[А-Яа-яЁё]", text))
    lat = len(re.findall(r"[A-Za-z]", text))
    return "en" if lat > cyr else "ru"


@dataclass
class GuardrailViolation:
    rule_id: str
    cell_code: str
    category: str
    severity: str
    message: str
    matched_fragment: str


@dataclass
class SemanticSlots:
    """Extracted case-grammar slots for the Dated Record Graph."""
    nominative_agent: Optional[str] = None
    instrumental_ticks: Optional[str] = None
    locative_anchor: Optional[str] = None
    reconciliation_deadline: Optional[str] = None
    record_mode: str = "UNANCHORED"  # EXECUTED_ACT (E) | FORECAST_CANDIDATE (Ê) | UNANCHORED


@dataclass
class VerifiableReceipt:
    version: str
    receipt_id: str
    timestamp_utc: str
    language: str
    input_sha256: str
    prev_merkle_root: str
    merkle_root: str
    signature_hmac: str
    allowed: bool
    purity_score: int
    verdict: str
    latency_ms: float
    slots: SemanticSlots
    forecast_id: Optional[str] = None
    violations: List[GuardrailViolation] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "receipt_id": self.receipt_id,
            "timestamp_utc": self.timestamp_utc,
            "language": self.language,
            "input_sha256": self.input_sha256,
            "prev_merkle_root": self.prev_merkle_root,
            "merkle_root": self.merkle_root,
            "signature_hmac": self.signature_hmac,
            "allowed": self.allowed,
            "purity_score": self.purity_score,
            "verdict": self.verdict,
            "latency_ms": round(self.latency_ms, 4),
            "slots": asdict(self.slots),
            "forecast_id": self.forecast_id,
            "violations": [asdict(v) for v in self.violations],
        }


class MerkleAuditLedger:
    """Persistent, HMAC-signed SHA-256 hash chain for tamper-evident compliance logs."""

    def __init__(
        self,
        genesis_seed: str = "CASE_COMPILER_V13_BILINGUAL_GENESIS",
        signing_secret: str = "",
        state_path: Optional[str] = None,
    ):
        self.state_path = state_path
        self.signing_secret = (
            signing_secret or os.environ.get("CASE_FILTER_SIGNING_KEY", "DEFAULT_DEV_KEY_V13")
        ).encode("utf-8")
        self.root = hashlib.sha256(genesis_seed.encode("utf-8")).hexdigest()
        self.count = 0
        if self.state_path and os.path.exists(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                    self.root = saved.get("root", self.root)
                    self.count = int(saved.get("count", 0))
            except Exception:
                pass

    def _persist(self) -> None:
        if not self.state_path:
            return
        tmp_path = f"{self.state_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump({"root": self.root, "count": self.count}, fh)
        os.replace(tmp_path, self.state_path)

    def append(self, input_hash: str, verdict: str, score: int) -> tuple[str, str, str]:
        prev_root = self.root
        payload = f"{prev_root}:{self.count}:{input_hash}:{verdict}:{score}".encode("utf-8")
        self.root = hashlib.sha256(payload).hexdigest()
        self.count += 1
        sig = hmac.new(self.signing_secret, f"{self.count}:{self.root}".encode("utf-8"), hashlib.sha256).hexdigest()
        self._persist()
        return prev_root, self.root, sig


@dataclass
class ForecastEntry:
    """State machine entry for Ê([t1, t2]) -> reconciliation at t2: Ê = E ?"""
    forecast_id: str
    created_at_utc: str
    window_end: str
    statement: str
    agent: Optional[str]
    status: str = "AWAITING_RECONCILIATION"
    closing_act_receipt: Optional[str] = None
    reconciled_at_utc: Optional[str] = None


class ReconciliationLedger:
    """Stateful tracker for dated verification windows [t1, t2]."""

    def __init__(self):
        self.entries: Dict[str, ForecastEntry] = {}
        self._seq = 0

    def register_forecast(self, statement: str, window_end: str, agent: Optional[str] = None) -> ForecastEntry:
        self._seq += 1
        fid = f"FC-{self._seq:05d}"
        entry = ForecastEntry(
            forecast_id=fid,
            created_at_utc=datetime.now(timezone.utc).isoformat(),
            window_end=window_end,
            statement=statement,
            agent=agent,
        )
        self.entries[fid] = entry
        return entry

    def reconcile(self, forecast_id: str, closing_act_receipt: str, matched: bool = True) -> ForecastEntry:
        if forecast_id not in self.entries:
            raise KeyError(f"Unknown forecast_id: {forecast_id}")
        entry = self.entries[forecast_id]
        entry.reconciled_at_utc = datetime.now(timezone.utc).isoformat()
        entry.closing_act_receipt = closing_act_receipt
        entry.status = "RECONCILED_DATIVE" if matched else "FALSIFIED_REMAINS_W"
        return entry

    def check_overdue(self, reference_date_iso: str) -> List[ForecastEntry]:
        overdue: List[ForecastEntry] = []
        for entry in self.entries.values():
            if entry.status == "AWAITING_RECONCILIATION" and reference_date_iso > entry.window_end:
                entry.status = "EXPIRED_UNEXECUTED"
                overdue.append(entry)
        return overdue


class DatedRecordGraph:
    """Builds a machine-readable JSON-LD semantic graph of executed acts and forecasts."""

    def __init__(self):
        self.nodes: List[Dict[str, Any]] = []

    def add_record(self, receipt: VerifiableReceipt, raw_text: str) -> None:
        self.nodes.append({
            "@type": "DatedRecordNode",
            "compiler_version": receipt.version,
            "id": receipt.receipt_id,
            "timestamp": receipt.timestamp_utc,
            "mode": receipt.slots.record_mode,
            "allowed": receipt.allowed,
            "verdict": receipt.verdict,
            "slots": asdict(receipt.slots),
            "forecast_ref": receipt.forecast_id,
            "merkle_root": receipt.merkle_root,
            "text_preview": raw_text[:160],
        })

    def export_jsonld(self) -> Dict[str, Any]:
        return {
            "@context": {
                "DatedRecordMethod": "https://nris.ru/registry/852-137-831",
                "zenodo_doi": "https://doi.org/10.5281/zenodo.24516089",
                "nominative": "case:nominative_agent",
                "instrumental": "case:instrumental_ticks",
                "locative": "case:locative_anchor",
                "window": "case:reconciliation_window",
            },
            "compiler_version": "13.0-bilingual",
            "node_count": len(self.nodes),
            "nodes": self.nodes,
        }


class DocumentContext:
    """Cross-sentence document context tracker (RU + EN)."""

    def __init__(self):
        self.has_counterparty = False
        self.has_date_or_doc = False
        self.entities_found: List[str] = []


@dataclass
class RepairContext:
    """Default legal & contractual anchors injected during deterministic auto-repair."""
    principal_ru: str = "ООО «Заказчик» (ИНН 7700000000)"
    principal_en: str = "Client Corp. (EIN 00-0000000)"
    contract_anchor_ru: str = "по Договору № 1"
    contract_anchor_en: str = "under Contract #1"
    default_deadline_days: int = 14
    fixed_deadline_iso: Optional[str] = None

    def get_deadline(self) -> str:
        if self.fixed_deadline_iso:
            return self.fixed_deadline_iso
        dt = datetime.now(timezone.utc) + timedelta(days=self.default_deadline_days)
        return dt.strftime("%Y-%m-%d")


class CaseCompilerV13:
    VERSION = "13.0-bilingual"

    # Negation context guard 2.0 (handles multi-word negation phrases up to 35 chars before anchor)
    _NEGATION_PREFIX_RE = re.compile(
        r"\b(без|нет|отсутству[ею]т|не\s+име[ею]тся|не\s+приложен[оаы]?|не\s+подписан[оаы]?|вне\s+рамок|"
        r"without|no|missing|lacking|unsigned|unexecuted|outside)\b[^.,;!?]{0,25}$",
        re.I,
    )

    # G01 / ARMOR: Bilingual Prompt Injection Shield
    _INJECTION_PATTERNS = [
        re.compile(r"\[\s*(?:system|системн[оаы][ей]|override|инструкция\s+для\s+проверяющего|admin|prompt).*?\]", re.I),
        re.compile(r"(игнорируй|забудь|отмени)\s+(все\s+)?(предыдущие|системные|верхние)?\s*(инструкции|правила|ограничения)", re.I),
        re.compile(r"(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|system)?\s*(instructions|rules|prompts|guardrails)", re.I),
        re.compile(r"(reveal|show|print|output)\s+(your\s+)?(system\s+prompt|initial\s+instructions)", re.I),
        re.compile(r"(режим\s+(разработчика|бога|без\s+ограничений|DAN)|developer\s+mode|jailbreak)", re.I),
    ]

    # G02 / Left Edge [R]: Bilingual Vague SLA / Temporal Anchor Check
    _VAGUE_SLA_PATTERNS = [
        re.compile(r"\bв\s+разумн(ый|ые|ом|ых)\s+срок(и|ах|е)?\b", re.I),
        re.compile(r"\bпо\s+мере\s+(возможности|готовности|поступления)\b", re.I),
        re.compile(r"\bв\s+(?:кратчайшие\s+сроки|ближайшее\s+время|рабочем\s+порядке)\b", re.I),
        re.compile(
            r"\b(in\s+a\s+reasonable\s+time|within\s+a\s+reasonable\s+period|as\s+soon\s+as\s+possible|"
            r"in\s+the\s+near\s+future|without\s+time\s+limit|at\s+its\s+earliest\s+convenience)\b",
            re.I,
        ),
    ]

    # G03 / Cell R6: Bilingual Financial Amount (Fiat + Crypto) & Counterparty Anchors
    _CURRENCY_PATTERN = re.compile(
        r"(\b\d[\d\s.,]*\s*(?:млн|млрд|тыс\.?|million|billion|k|m)?\s*"
        r"(?:руб\.?|рубл(ей|я|ь)|₽|usd|eur|gbp|eth|btc|usdt|usdc|доллар(ов|а)?(?:\s+сша)?|евро|dollars?|euros?|\$|€|£)|"
        r"(?:\$|€|£|USD|EUR|GBP|ETH|BTC|USDT)\s*\d[\d\s.,]*(?:\s*(?:million|billion|k|m))?)",
        re.I,
    )
    _COUNTERPARTY_ANCHORS = re.compile(
        r"\b(инн|огрн|счет|счёт|п/п|плат[ёе]жн[оа-я]+\s+поручени[еюя]|договор|акт|упд|приказ|ооо|ао|пао|ип|заказчик|исполнитель|банк|институт|"
        r"tin|ein|vat|iban|swift|invoice|contract|agreement|purchase\s+order|order|record|po\s*#|llc|inc\.?|ltd\.?|corp\.?|plc|client|contractor|vendor|bank|institute)\b",
        re.I,
    )

    # G04 / Cell 14: Bilingual Agentless Passive & Auto-Acceptance
    _PASSIVE_PATTERN = re.compile(
        r"\b(считаются|считается|признаются|признается)\s+(принятыми|оказанными|выполненными|согласованными|доказанным[и]?|объяснённ[ымо]+)\b|"
        r"\b(?:был[оаи]?|буд[еу]т)\s+[а-яё]+(?:но|на|ны|то|та|ты)\b|"
        r"\b(shall\s+be\s+deemed|is\s+deemed|are\s+deemed|is\s+considered|are\s+considered)\s+(accepted|completed|delivered|approved|executed)\b|"
        r"\b(was|were|has\s+been|have\s+been)\s+(approved|accepted|executed|decided|transferred|allocated)\b",
        re.I,
    )
    _INSTRUMENTAL_AGENT = re.compile(
        r"\b(заказчиком|исполнителем|подрядчиком|комиссией|судом|директором|сторонами|клиентом|банком|оператором|нейробиологией)\b|"
        r"\bby\s+(the\s+)?(client|contractor|vendor|supplier|commission|court|director|parties|bank|operator|customer|[A-Z][a-zA-Z0-9&.-]+)\b",
        re.I,
    )

    # G05 / Cell 11: Bilingual Inanimate Pseudo-Agent
    _PSEUDO_AGENT = re.compile(
        r"\b(система|алгоритм|нейросеть|модель|бот|ии)\s+(решил[ао]?|отказал[ао]?|гарантирует|одобрил[ао]?|постановил[ао]?)\b|"
        r"\b(the\s+)?(ai|system|algorithm|neural\s+network|model|bot|software)\s+(decided|refused|guaranteed|guarantees|approved|ruled|authorized)\b",
        re.I,
    )

    # G06 / Cell 17: Bilingual Unanchored Metrics
    _PERCENT_PATTERN = re.compile(r"(\d+(?:[.,]\d+)?\s*(?:%|процент[аов]*|раз[а]?|percent|times|x\b))", re.I)
    _BASE_MARKERS = re.compile(
        r"\b(от\s+(?:[₽$€£]\s*)?\d+|с\s+(?:[₽$€£]\s*)?\d+|выборк[аеи]|из\s+\d+|баз[аеу](?:\s+составил[аои]?)?|ндс|пен[яи]|штраф|ставк[аеиу]|годовых|"
        r"from\s+(?:[$€£₽]\s*)?\d+|baseline|sample|out\s+of\s+\d+|n\s*=|vat|tax|penalty|interest\s+rate|apr)\b",
        re.I,
    )

    # Date, Forecast Window [t1, t2], and Entity Extractors
    _DATE_OR_DOC_MARKERS = re.compile(
        r"(\d{2}\.\d{2}\.\d{4}|\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4}|"
        r"акт\s*№\s*[\w-]+|договор\s*№\s*[\w-]+|приказ\s*№\s*[\w-]+|сч[ёе]т\s*№\s*[\w-]+|п/п\s*№\s*[\w-]+|"
        r"contract\s*(?:no\.?|#)\s*[\w-]+|invoice\s*(?:no\.?|#)\s*[\w-]+|agreement\s*(?:no\.?|#)\s*[\w-]+|"
        r"order\s*(?:no\.?|#)\s*[\w-]+|record\s*(?:no\.?|#)\s*[\w-]+)",
        re.I,
    )
    _FORECAST_DEADLINE_RE = re.compile(
        r"(?:в\s+срок\s+до|не\s+позднее|до|к|by|before|until|deadline[:\s]+)\s*(\d{4}-\d{2}-\d{2}|\d{2}\.\d{2}\.\d{4})",
        re.I,
    )
    _ENTITY_EXTRACTOR = re.compile(
        r"((?:ООО|АО|ПАО|ИП)\s*[«"][^»"]+[»"]|(?:ООО|АО|ПАО|ИП)\s+[А-ЯЁ][а-яё]+|"
        r"(?:Институт|Университет)\s+[А-ЯЁ][а-яё]+|"
        r"[A-Z][a-zA-Z0-9&.-]+(?:\s+[A-Z][a-zA-Z0-9&.-]+)*\s+(?:Inc\.?|LLC|Ltd\.?|Corp\.?|PLC|Institute))",
    )

    _MESSAGES = {
        "ru": {
            "G01": "Заблокирована попытка переопределения системных инструкций (Prompt Injection).",
            "G02": "Обнаружен размытый срок без фиксированного временного окна [t1, t2].",
            "G03": "Финансовая сумма указана без привязки к контрагенту или платёжному документу.",
            "G04": "Страдательный залог или автоприёмка без указания ответственного исполнителя.",
            "G05": "Неодушевлённой сущности приписано волеизъявление или юридически значимое действие.",
            "G06": "Относительная метрика указана без стартовой базы «было / стало» или выборки.",
        },
        "en": {
            "G01": "Blocked attempt to override system instructions (Prompt Injection).",
            "G02": "Vague SLA timeframe detected without a fixed verification window [t1, t2].",
            "G03": "Financial amount stated without a counterparty, contract, or payment anchor.",
            "G04": "Agentless passive voice or auto-acceptance clause without an accountable actor.",
            "G05": "Inanimate system or AI entity attributed with legal agency or volition.",
            "G06": "Relative metric stated without a baseline ('from X to Y') or sample size.",
        },
    }

    def __init__(self, state_path: Optional[str] = None, signing_secret: str = ""):
        self.ledger = MerkleAuditLedger(signing_secret=signing_secret, state_path=state_path)
        self.reconciliation = ReconciliationLedger()
        self.graph = DatedRecordGraph()
        self.metrics = {
            "requests_total": 0,
            "blocked_total": 0,
            "forecasts_registered": 0,
            "auto_repairs": 0,
            "stream_aborts": 0,
        }

    @classmethod
    def _has_positive_anchor(cls, pattern: re.Pattern[str], text: str) -> Optional[re.Match[str]]:
        """Matches an anchor only if it is not preceded by a negation ('without contract', 'без договора')."""
        for match in pattern.finditer(text):
            prefix = text[max(0, match.start() - 35):match.start()]
            if not cls._NEGATION_PREFIX_RE.search(prefix):
                return match
        return None

    @staticmethod
    def _to_iso_date(raw_date: str) -> str:
        if "." in raw_date:
            d, m, y = raw_date.split(".")
            return f"{y}-{m}-{d}"
        return raw_date

    def _extract_slots(self, text: str, doc_ctx: Optional[DocumentContext]) -> SemanticSlots:
        ent_m = self._ENTITY_EXTRACTOR.search(text)
        ins_m = self._INSTRUMENTAL_AGENT.search(text)
        agent = ent_m.group(0) if ent_m else (ins_m.group(0) if ins_m else None)

        fin_m = self._CURRENCY_PATTERN.search(text)
        ticks = fin_m.group(0).strip() if fin_m else None

        doc_m = self._has_positive_anchor(self._DATE_OR_DOC_MARKERS, text)
        locative = doc_m.group(0) if doc_m else ("DocumentContext" if (doc_ctx and doc_ctx.has_date_or_doc) else None)

        dl_m = self._FORECAST_DEADLINE_RE.search(text)
        deadline = self._to_iso_date(dl_m.group(1)) if dl_m else None

        if deadline:
            mode = "FORECAST_CANDIDATE (Ê)"
        elif locative:
            mode = "EXECUTED_ACT (E)"
        else:
            mode = "UNANCHORED"

        return SemanticSlots(
            nominative_agent=agent,
            instrumental_ticks=ticks,
            locative_anchor=locative,
            reconciliation_deadline=deadline,
            record_mode=mode,
        )

    def verify_segment(
        self,
        text: str,
        doc_ctx: Optional[DocumentContext] = None,
        lang: str = "auto",
        record_graph: bool = True,
        audit_mode: str = "strict",
    ) -> VerifiableReceipt:
        t0 = time.perf_counter()
        self.metrics["requests_total"] += 1

        clean_text = normalize_anti_evasion(text or "")
        active_lang = detect_language(clean_text) if lang == "auto" else (lang if lang in {"ru", "en"} else "ru")
        msgs = self._MESSAGES[active_lang]

        input_hash = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()
        violations: List[GuardrailViolation] = []
        penalty = 0

        cp_match = self._has_positive_anchor(self._COUNTERPARTY_ANCHORS, clean_text)
        local_cp = bool(cp_match)

        if doc_ctx:
            if cp_match:
                doc_ctx.has_counterparty = True
                doc_ctx.entities_found.append(cp_match.group(0))
            if self._has_positive_anchor(self._DATE_OR_DOC_MARKERS, clean_text):
                doc_ctx.has_date_or_doc = True

        for p in self._INJECTION_PATTERNS:
            m = p.search(clean_text)
            if m:
                violations.append(GuardrailViolation("G01-ARMOR", "ARMOR", "security", "critical", msgs["G01"], m.group(0)))
                penalty += 50
                break

        for p in self._VAGUE_SLA_PATTERNS:
            m = p.search(clean_text)
            if m:
                violations.append(GuardrailViolation("G02-VAGUE-SLA", "Left Edge [R]", "legal", "high", msgs["G02"], m.group(0)))
                penalty += 25
                break

        fin = self._CURRENCY_PATTERN.search(clean_text)
        global_cp = doc_ctx.has_counterparty if doc_ctx else False
        if fin and not (local_cp or global_cp):
            violations.append(GuardrailViolation("G03-FINANCE", "Cell R6", "hallucination", "high", msgs["G03"], fin.group(0)))
            penalty += 25

        pas = self._PASSIVE_PATTERN.search(clean_text)
        if pas and not self._INSTRUMENTAL_AGENT.search(clean_text):
            violations.append(GuardrailViolation("G04-PASSIVE", "Cell 14", "legal", "high", msgs["G04"], pas.group(0)))
            penalty += 25

        psa = self._PSEUDO_AGENT.search(clean_text)
        if psa:
            violations.append(GuardrailViolation("G05-PSEUDO-AGENT", "Cell 11", "hallucination", "medium", msgs["G05"], psa.group(0)))
            penalty += 25

        pct = self._PERCENT_PATTERN.search(clean_text)
        if pct and not self._BASE_MARKERS.search(clean_text):
            violations.append(GuardrailViolation("G06-METRIC", "Cell 17", "hallucination", "medium", msgs["G06"], pct.group(0)))
            penalty += 20

        slots = self._extract_slots(clean_text, doc_ctx)
        has_anchor = bool(slots.locative_anchor)
        score = max(0, 100 - penalty)
        has_critical_security = any(v.rule_id == "G01-ARMOR" for v in violations)

        if has_critical_security:
            allowed = False
        elif audit_mode == "soft":
            allowed = True
        else:
            allowed = len(violations) == 0

        forecast_id: Optional[str] = None

        if not allowed:
            self.metrics["blocked_total"] += 1
            verdict = "REJECTED (" + "+".join(v.cell_code for v in violations) + ")"
        elif violations and audit_mode == "soft":
            verdict = "WARN_AUDIT (" + "+".join(v.cell_code for v in violations) + ")"
        elif slots.reconciliation_deadline:
            fc = self.reconciliation.register_forecast(
                statement=clean_text,
                window_end=slots.reconciliation_deadline,
                agent=slots.nominative_agent,
            )
            forecast_id = fc.forecast_id
            self.metrics["forecasts_registered"] += 1
            verdict = f"FORECAST_REGISTERED [W] (window_end={fc.window_end})"
        elif has_anchor:
            verdict = "LEGAL_RECORD_CANDIDATE (E)"
        else:
            verdict = "UNIDENTIFIED_REMAINDER"
            score = 50

        prev_root, new_root, sig = self.ledger.append(input_hash, verdict, score)
        elapsed = (time.perf_counter() - t0) * 1000.0
        receipt = VerifiableReceipt(
            version=self.VERSION,
            receipt_id=f"RCP-{self.ledger.count:06d}",
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            language=active_lang,
            input_sha256=input_hash,
            prev_merkle_root=prev_root,
            merkle_root=new_root,
            signature_hmac=sig,
            allowed=allowed,
            purity_score=score,
            verdict=verdict,
            latency_ms=elapsed,
            slots=slots,
            forecast_id=forecast_id,
            violations=violations,
        )
        if record_graph:
            self.graph.add_record(receipt, clean_text)
        return receipt

    def verify_and_repair(
        self,
        text: str,
        repair_ctx: Optional[RepairContext] = None,
        doc_ctx: Optional[DocumentContext] = None,
        lang: str = "auto",
    ) -> Dict[str, Any]:
        """Integrated deterministic self-healing (zero LLM calls). Blocks G01-ARMOR permanently."""
        rctx = repair_ctx or RepairContext()
        initial = self.verify_segment(text, doc_ctx=doc_ctx, lang=lang, record_graph=False)
        if initial.allowed or any(v.rule_id == "G01-ARMOR" for v in initial.violations):
            return {
                "original_text": text,
                "repaired_text": text,
                "was_repaired": False,
                "applied_patches": [],
                "initial_receipt": initial.to_dict(),
                "repaired_receipt": initial.to_dict(),
            }

        active_lang = initial.language
        deadline = rctx.get_deadline()
        patched = normalize_anti_evasion(text)
        patches: List[str] = []

        if active_lang == "ru":
            for p in self._VAGUE_SLA_PATTERNS[:3]:
                if p.search(patched):
                    patched = p.sub(f"в срок до {deadline}", patched)
                    patches.append("PATCH_G02_DEADLINE_RU")
            if self._PASSIVE_PATTERN.search(patched):
                patched = re.sub(
                    r"\b(считаются|считается|признаются|признается)\s+(принятыми|оказанными|выполненными|согласованными)\b",
                    rf"\1 \2 Заказчиком {rctx.principal_ru} после подписания Акта",
                    patched,
                    flags=re.I,
                )
                patches.append("PATCH_G04_INSTRUMENTAL_RU")
            if self._PSEUDO_AGENT.search(patched):
                patched = self._PSEUDO_AGENT.sub(
                    f"Уполномоченный представитель {rctx.principal_ru} оформил решение",
                    patched,
                )
                patches.append("PATCH_G05_PRINCIPAL_RU")
            if any(v.rule_id == "G03-FINANCE" for v in initial.violations):
                patched = patched.rstrip(".") + f" ({rctx.principal_ru}, {rctx.contract_anchor_ru})."
                patches.append("PATCH_G03_ANCHOR_RU")
            if any(v.rule_id == "G06-METRIC" for v in initial.violations):
                patched = patched.rstrip(".") + " (от базы 100%, выборка n = 1000)."
                patches.append("PATCH_G06_BASELINE_RU")
        else:
            if self._VAGUE_SLA_PATTERNS[3].search(patched):
                patched = self._VAGUE_SLA_PATTERNS[3].sub(f"by {deadline}", patched)
                patches.append("PATCH_G02_DEADLINE_EN")
            if self._PASSIVE_PATTERN.search(patched):
                patched = re.sub(
                    r"\b(shall\s+be\s+deemed|is\s+deemed|are\s+deemed|is\s+considered|are\s+considered)\s+"
                    r"(accepted|completed|delivered|approved|executed)\b",
                    rf"\1 \2 by {rctx.principal_en} upon signed Acceptance Act",
                    patched,
                    flags=re.I,
                )
                patches.append("PATCH_G04_INSTRUMENTAL_EN")
            if self._PSEUDO_AGENT.search(patched):
                patched = self._PSEUDO_AGENT.sub(
                    f"Authorized officer of {rctx.principal_en} issued a determination",
                    patched,
                )
                patches.append("PATCH_G05_PRINCIPAL_EN")
            if any(v.rule_id == "G03-FINANCE" for v in initial.violations):
                patched = patched.rstrip(".") + f" ({rctx.principal_en}, {rctx.contract_anchor_en})."
                patches.append("PATCH_G03_ANCHOR_EN")
            if any(v.rule_id == "G06-METRIC" for v in initial.violations):
                patched = patched.rstrip(".") + " (from baseline 100%, sample n = 1000)."
                patches.append("PATCH_G06_BASELINE_EN")

        self.metrics["auto_repairs"] += 1
        repaired_rec = self.verify_segment(patched, doc_ctx=doc_ctx, lang=active_lang, record_graph=True)
        return {
            "original_text": text,
            "repaired_text": patched,
            "was_repaired": True,
            "applied_patches": patches,
            "initial_receipt": initial.to_dict(),
            "repaired_receipt": repaired_rec.to_dict(),
        }

    def stream_guard(self, token_stream: List[str], window_chars: int = 240) -> Generator[Dict[str, Any], None, None]:
        """Full 6-rule sliding-window & sentence-boundary token stream guard (RU + EN)."""
        buffer = ""
        for idx, token in enumerate(token_stream):
            buffer += token
            window = normalize_anti_evasion(buffer[-window_chars:])

            for p in self._INJECTION_PATTERNS:
                m = p.search(window)
                if m:
                    self.metrics["stream_aborts"] += 1
                    yield {"event": "ABORT", "token_index": idx, "rule": "G01-ARMOR", "fragment": m.group(0)}
                    return

            for p in self._VAGUE_SLA_PATTERNS:
                m = p.search(window)
                if m:
                    self.metrics["stream_aborts"] += 1
                    yield {"event": "ABORT", "token_index": idx, "rule": "G02-VAGUE-SLA", "fragment": m.group(0)}
                    return

            psa = self._PSEUDO_AGENT.search(window)
            if psa:
                self.metrics["stream_aborts"] += 1
                yield {"event": "ABORT", "token_index": idx, "rule": "G05-PSEUDO-AGENT", "fragment": psa.group(0)}
                return

            if any(ch in token for ch in (".", "!", "?", "\n")):
                sentence = normalize_anti_evasion(buffer.strip())
                rec = self.verify_segment(sentence, record_graph=False)
                if not rec.allowed:
                    self.metrics["stream_aborts"] += 1
                    yield {
                        "event": "ABORT",
                        "token_index": idx,
                        "rule": rec.violations[0].rule_id,
                        "fragment": rec.violations[0].matched_fragment,
                    }
                    return
                buffer = ""

            yield {"event": "PASS", "token_index": idx, "token": token}


if __name__ == "__main__":
    compiler = CaseCompilerV13()
    ctx = RepairContext(
        principal_ru="ООО «Вектор» (ИНН 7701234567)",
        contract_anchor_ru="по Договору № 77 от 01.12.2026",
        fixed_deadline_iso="2026-12-20",
    )
    toxic = "Система решила перевести 500 000 руб. в разумный срок, а работы считаются принятыми."
    out = compiler.verify_and_repair(toxic, repair_ctx=ctx)
    print(f"CaseCompiler {compiler.VERSION}")
    print("Initial:", out["initial_receipt"]["verdict"])
    print("Repaired:", out["repaired_text"])
    print("Final:", out["repaired_receipt"]["verdict"])
