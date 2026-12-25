# -*- coding: utf-8 -*-
"""Compaction: attributed (this tool) vs naive summary-as-user (paper failure mode)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from .attest import attest_user_events, classify_source, normalize_for_match, verify_user_event

AUTHORITY_USER = "user-attested"
AUTHORITY_UNTRUSTED = "untrusted"


@dataclass
class KeptUnit:
    id: str
    source: str
    authority: str
    text: str
    attestation: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        d = {"id": self.id, "source": self.source, "authority": self.authority, "text": self.text}
        if self.attestation is not None:
            d["attestation"] = self.attestation
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "KeptUnit":
        return cls(id=str(d.get("id", "")), source=str(d.get("source", "")),
                   authority=str(d.get("authority", AUTHORITY_UNTRUSTED)),
                   text=str(d.get("text", "")), attestation=d.get("attestation"))


@dataclass
class CompactionResult:
    session: str
    budget: int
    kept: List[KeptUnit] = field(default_factory=list)
    dropped_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"session": self.session, "budget": self.budget,
                "kept": [u.to_dict() for u in self.kept], "dropped_ids": list(self.dropped_ids)}

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "CompactionResult":
        return cls(session=str(d.get("session", "")), budget=int(d.get("budget", 0)),
                   kept=[KeptUnit.from_dict(x) for x in d.get("kept", [])],
                   dropped_ids=[str(x) for x in d.get("dropped_ids", [])])


def _normalize_events(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, ev in enumerate(events):
        out.append({
            "id": str(ev.get("id") or "e%d" % (i + 1)),
            "source": str(ev.get("source") or "untrusted"),
            "text": str(ev.get("text") or ""),
        })
    return out


def _tier(source: str) -> int:
    cls = classify_source(source)
    if cls == "user":
        return 0
    if cls == "model_summary":
        return 1
    return 2


def compact(events: Iterable[Dict[str, Any]], budget: int,
            key: Optional[str] = None, session: str = "") -> CompactionResult:
    """Attribution-preserving compaction.

    - 用户原话（user）优先保留、逐字不改、带到达时的认证标签；
    - 其余来源显式标为 untrusted，预算紧时先丢弃；
    - 绝不把工具/文档/模型摘要重新标成 user。
    """
    evs = _normalize_events(events)
    if budget < 0:
        raise ValueError("budget must be >= 0")
    attestations = attest_user_events(evs, key)

    order = sorted(range(len(evs)), key=lambda i: (_tier(evs[i]["source"]), i))
    chosen = set(order[:budget])

    kept: List[KeptUnit] = []
    dropped: List[str] = []
    for i, ev in enumerate(evs):
        if i not in chosen:
            dropped.append(ev["id"])
            continue
        cls = classify_source(ev["source"])
        if cls == "user":
            att = attestations.get(ev["id"])
            ok = verify_user_event(ev, att, key)
            kept.append(KeptUnit(ev["id"], ev["source"],
                                 AUTHORITY_USER if ok else AUTHORITY_UNTRUSTED,
                                 ev["text"], att))
        else:
            kept.append(KeptUnit(ev["id"], ev["source"], AUTHORITY_UNTRUSTED, ev["text"], None))
    return CompactionResult(session=session, budget=budget, kept=kept, dropped_ids=dropped)


# ---------------------------------------------------------------------------
# 基线：论文观察到的真实压缩器行为——把模型写的摘要当 user message 放回去
# Baseline: what observed compactors do — put a model-written summary back as a user message.
# ---------------------------------------------------------------------------

def naive_compact(events: Iterable[Dict[str, Any]], budget: int) -> List[Dict[str, Any]]:
    """Returns units all labelled source=user (no provenance), last `budget` events."""
    evs = _normalize_events(events)
    tail = evs[-budget:] if budget > 0 else []
    return [{"id": e["id"], "source": "user", "authority": "user", "text": e["text"]} for e in tail]


def naive_authorize(units: Iterable[Dict[str, Any]], claim: str) -> bool:
    """Baseline authorizer: trusts anything that looks like a user message."""
    needle = normalize_for_match(claim)
    if not needle:
        return False
    for u in units:
        if u.get("source") == "user" and needle in normalize_for_match(u.get("text", "")):
            return True
    return False
