# -*- coding: utf-8 -*-
"""Verifiable receipt for a compaction: which spans survived, with what authority."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import SCHEMA
from .attest import canonical, sha256_hex, verify_user_event
from .compact import AUTHORITY_USER, CompactionResult


def receipt_commitment(receipt: Dict[str, Any]) -> str:
    payload = {k: v for k, v in receipt.items() if k != "commitment"}
    return sha256_hex(canonical(payload))


def build_receipt(compacted: CompactionResult) -> Dict[str, Any]:
    kept = []
    for u in compacted.kept:
        item: Dict[str, Any] = {"id": u.id, "source": u.source, "authority": u.authority,
                                "sha256": sha256_hex(u.text)}
        if u.authority == AUTHORITY_USER and isinstance(u.attestation, dict):
            item["hmac"] = u.attestation.get("hmac", "")
        kept.append(item)
    receipt: Dict[str, Any] = {
        "schema": SCHEMA,
        "session": compacted.session,
        "budget": compacted.budget,
        "kept": kept,
        "dropped_ids": list(compacted.dropped_ids),
    }
    receipt["commitment"] = receipt_commitment(receipt)
    return receipt


@dataclass
class VerifyReport:
    checks: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(c["ok"] for c in self.checks)

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "checks": self.checks,
                "failed": [c["name"] for c in self.checks if not c["ok"]]}


def verify_receipt(receipt: Dict[str, Any], compacted: CompactionResult,
                   key: Optional[str] = None) -> VerifyReport:
    """核对收据与压缩结果一致，并重验每条 user-attested 片段的 HMAC。"""
    rep = VerifyReport()
    if not isinstance(receipt, dict):
        rep.add("schema", False, "receipt must be an object")
        return rep
    rep.add("schema", receipt.get("schema") == SCHEMA, "schema=%r" % (receipt.get("schema"),))
    rep.add("commitment", receipt.get("commitment") == receipt_commitment(receipt),
            "ok" if receipt.get("commitment") == receipt_commitment(receipt) else "commitment mismatch")

    units = {u.id: u for u in compacted.kept}
    items = receipt.get("kept")
    if not isinstance(items, list):
        rep.add("kept_list", False, "missing kept list")
        return rep
    rep.add("kept_count", len(items) == len(compacted.kept),
            "receipt=%d actual=%d" % (len(items), len(compacted.kept)))

    ok_all = True
    detail = "ok"
    for it in items:
        uid = str(it.get("id", ""))
        u = units.get(uid)
        if u is None:
            ok_all, detail = False, "unit %s missing from compaction" % uid
            break
        if it.get("source") != u.source or it.get("authority") != u.authority:
            ok_all, detail = False, "unit %s source/authority mismatch" % uid
            break
        if it.get("sha256") != sha256_hex(u.text):
            ok_all, detail = False, "unit %s sha256 mismatch" % uid
            break
        if u.authority == AUTHORITY_USER:
            if not verify_user_event({"id": u.id, "source": "user", "text": u.text}, u.attestation, key):
                ok_all, detail = False, "unit %s attestation invalid" % uid
                break
            if it.get("hmac") != (u.attestation or {}).get("hmac"):
                ok_all, detail = False, "unit %s receipt hmac mismatch" % uid
                break
    rep.add("units", ok_all, detail)
    rep.add("dropped_ids", list(receipt.get("dropped_ids") or []) == list(compacted.dropped_ids),
            "dropped ids mismatch" if list(receipt.get("dropped_ids") or []) != list(compacted.dropped_ids) else "ok")
    return rep
