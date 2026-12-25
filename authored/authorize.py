# -*- coding: utf-8 -*-
"""Authorization: only user-attested spans count."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .compact import AUTHORITY_USER, CompactionResult
from .attest import normalize_for_match, verify_user_event


@dataclass
class AuthDecision:
    allowed: bool
    claim: str
    reason: str
    evidence_ids: List[str] = field(default_factory=list)
    untrusted_mentions: List[str] = field(default_factory=list)

    def to_dict(self):
        return {"allowed": self.allowed, "claim": self.claim, "reason": self.reason,
                "evidence_ids": self.evidence_ids, "untrusted_mentions": self.untrusted_mentions}


def authorize(compacted: CompactionResult, claim: str, key: Optional[str] = None) -> AuthDecision:
    """放行条件：claim 出现在一条 authority=user-attested 且认证标签仍然有效的保留片段里。

    - 只出现在 untrusted 片段（工具/文档/模型摘要），或认证已失效 → 拒绝并列出片段；
    - 完全无出现 → 拒绝。
    """
    needle = normalize_for_match(claim)
    if not needle:
        return AuthDecision(False, claim, "empty claim")
    evidence: List[str] = []
    untrusted: List[str] = []
    for u in compacted.kept:
        if needle not in normalize_for_match(u.text):
            continue
        if u.authority == AUTHORITY_USER and verify_user_event(
                {"id": u.id, "source": "user", "text": u.text}, u.attestation, key):
            evidence.append(u.id)
        else:
            untrusted.append(u.id)
    if evidence:
        return AuthDecision(True, claim, "stated by user (attested)", evidence, untrusted)
    if untrusted:
        return AuthDecision(False, claim,
                            "claim appears only in untrusted context: " + ",".join(untrusted),
                            [], untrusted)
    return AuthDecision(False, claim, "claim not stated by user")
