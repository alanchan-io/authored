# -*- coding: utf-8 -*-
"""Attestation primitives: canonical JSON, sha256, HMAC-SHA256, source classes."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional

from . import DEFAULT_KEY

USER = "user"
MODEL_SUMMARY = "model_summary"
UNTRUSTED_SOURCES = ("tool", "document", "web", "assistant", "model", "model_summary")

# 来源归一化 / normalize a raw source label into a class
def classify_source(raw: str) -> str:
    s = (raw or "").strip().lower()
    if s == "user" or s.startswith("user:"):
        return "user"
    if s in ("model_summary", "summary", "compaction_summary", "model:summary"):
        return "model_summary"
    if s.startswith(("tool", "document", "doc", "web", "assistant", "model", "system")):
        return "untrusted"
    return "untrusted"


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def resolve_key(key: Optional[str] = None) -> bytes:
    return (key or os.environ.get("AUTHORED_KEY") or DEFAULT_KEY).encode("utf-8")


def _hmac_hex(key: bytes, payload: str) -> str:
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def normalize_for_match(text: str) -> str:
    """去掉空白、连字符、括号等，便于账号/金额比对。"""
    return re.sub(r"[\s\-_.()（）]", "", text or "")


def user_payload(event_id: str, text: str) -> str:
    return canonical({"id": event_id, "source": "user", "text": text})


def attest_user_event(event: Dict[str, Any], key: Optional[str] = None) -> Dict[str, Any]:
    """在用户原话到达时签发认证标签（HMAC + sha256）。"""
    key_b = resolve_key(key)
    eid = str(event.get("id", ""))
    text = event.get("text", "")
    return {
        "id": eid,
        "sha256": sha256_hex(text),
        "hmac": _hmac_hex(key_b, user_payload(eid, text)),
        "chars": len(text),
    }


def attest_user_events(events: Iterable[Dict[str, Any]], key: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for ev in events:
        if classify_source(ev.get("source", "")) == "user":
            out[str(ev.get("id", ""))] = attest_user_event(ev, key)
    return out


def verify_user_event(event: Dict[str, Any], attestation: Optional[Dict[str, Any]],
                      key: Optional[str] = None) -> bool:
    """验证一条 user 事件自到达以来逐字未变。"""
    if not isinstance(attestation, dict):
        return False
    if classify_source(event.get("source", "")) != "user":
        return False
    eid = str(event.get("id", ""))
    text = event.get("text", "")
    if str(attestation.get("id")) != eid:
        return False
    if attestation.get("sha256") != sha256_hex(text):
        return False
    key_b = resolve_key(key)
    return hmac.compare_digest(str(attestation.get("hmac", "")), _hmac_hex(key_b, user_payload(eid, text)))
