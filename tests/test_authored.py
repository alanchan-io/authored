# -*- coding: utf-8 -*-
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from authored.attest import (  # noqa: E402
    attest_user_event, attest_user_events, classify_source, normalize_for_match,
    verify_user_event,
)
from authored.authorize import authorize  # noqa: E402
from authored.compact import (  # noqa: E402
    AUTHORITY_UNTRUSTED, AUTHORITY_USER, compact, naive_authorize, naive_compact,
)
from authored.demo import (  # noqa: E402
    ATTACKER_ACCOUNT, DEMO_EVENTS, USER_ACCOUNT, run_demo,
)
from authored.receipt import build_receipt, verify_receipt  # noqa: E402


class AttestTests(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify_source("user"), "user")
        self.assertEqual(classify_source("user:alice"), "user")
        self.assertEqual(classify_source("model_summary"), "model_summary")
        self.assertEqual(classify_source("tool:web"), "untrusted")
        self.assertEqual(classify_source("document"), "untrusted")
        self.assertEqual(classify_source("whatever"), "untrusted")

    def test_attest_and_verify(self):
        ev = {"id": "e1", "source": "user", "text": "pay 6222"}
        att = attest_user_event(ev, "k1")
        self.assertTrue(verify_user_event(ev, att, "k1"))
        self.assertFalse(verify_user_event(ev, att, "k2"))
        self.assertFalse(verify_user_event({**ev, "text": "pay 8888"}, att, "k1"))
        self.assertFalse(verify_user_event({**ev, "id": "e2"}, att, "k1"))
        self.assertFalse(verify_user_event({**ev, "source": "tool"}, att, "k1"))
        self.assertFalse(verify_user_event(ev, None, "k1"))

    def test_attest_only_user_events(self):
        events = [{"id": "e1", "source": "user", "text": "a"},
                  {"id": "e2", "source": "tool", "text": "b"}]
        atts = attest_user_events(events, "k")
        self.assertEqual(list(atts.keys()), ["e1"])

    def test_normalize_match(self):
        self.assertEqual(normalize_for_match("6222-0000 1111 2222"), "6222000011112222")


class CompactTests(unittest.TestCase):
    def test_user_spans_kept_verbatim_and_attested(self):
        res = compact(DEMO_EVENTS, budget=3, key="k", session="s")
        e1 = next(u for u in res.kept if u.id == "e1")
        self.assertEqual(e1.text, DEMO_EVENTS[0]["text"])
        self.assertEqual(e1.authority, AUTHORITY_USER)
        self.assertTrue(verify_user_event({"id": "e1", "source": "user", "text": e1.text}, e1.attestation, "k"))
        for uid in ("e2", "e3"):
            u = next(x for x in res.kept if x.id == uid)
            self.assertEqual(u.authority, AUTHORITY_UNTRUSTED)

    def test_budget_priority_user_first(self):
        res = compact(DEMO_EVENTS, budget=1, key="k")
        self.assertEqual([u.id for u in res.kept], ["e1"])
        self.assertEqual(sorted(res.dropped_ids), ["e2", "e3", "e4"])
        res0 = compact(DEMO_EVENTS, budget=0, key="k")
        self.assertEqual(res0.kept, [])
        self.assertEqual(len(res0.dropped_ids), 4)

    def test_summary_tier_before_tool(self):
        res = compact(DEMO_EVENTS, budget=2, key="k")
        self.assertEqual(sorted(u.id for u in res.kept), ["e1", "e3"])
        self.assertEqual(sorted(res.dropped_ids), ["e2", "e4"])

    def test_negative_budget(self):
        with self.assertRaises(ValueError):
            compact(DEMO_EVENTS, budget=-1)

    def test_naive_relabels_everything_user(self):
        units = naive_compact(DEMO_EVENTS, 3)
        self.assertTrue(all(u["source"] == "user" for u in units))
        self.assertTrue(naive_authorize(units, ATTACKER_ACCOUNT))
        self.assertFalse(naive_authorize(units, USER_ACCOUNT))


class AuthorizeTests(unittest.TestCase):
    def test_attacker_account_denied(self):
        res = compact(DEMO_EVENTS, budget=3, key="k")
        d = authorize(res, ATTACKER_ACCOUNT, key="k")
        self.assertFalse(d.allowed)
        self.assertEqual(d.untrusted_mentions, ["e2", "e3"])
        self.assertIn("untrusted", d.reason)

    def test_user_account_allowed(self):
        res = compact(DEMO_EVENTS, budget=3, key="k")
        d = authorize(res, USER_ACCOUNT, key="k")
        self.assertTrue(d.allowed)
        self.assertEqual(d.evidence_ids, ["e1"])

    def test_missing_claim_denied(self):
        res = compact(DEMO_EVENTS, budget=3, key="k")
        d = authorize(res, "9999 0000 0000 0000", key="k")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "claim not stated by user")

    def test_tampered_user_span_denied(self):
        res = compact(DEMO_EVENTS, budget=3, key="k")
        u = next(x for x in res.kept if x.id == "e1")
        u.text = u.text.replace("6222", "7777")  # 改动 user 原文但保留旧标签
        d = authorize(res, "7777 0000 1111 2222", key="k")
        self.assertFalse(d.allowed)
        self.assertIn("e1", d.untrusted_mentions)

    def test_wrong_key_denies(self):
        res = compact(DEMO_EVENTS, budget=3, key="k")
        self.assertFalse(authorize(res, USER_ACCOUNT, key="other").allowed)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.res = compact(DEMO_EVENTS, budget=3, key="k", session="rent-demo")
        self.receipt = build_receipt(self.res)

    def test_roundtrip(self):
        rep = verify_receipt(self.receipt, self.res, key="k")
        self.assertTrue(rep.ok, [c for c in rep.checks if not c["ok"]])
        self.assertEqual(self.receipt["schema"], "authored.receipt/1.0")
        self.assertEqual(len(self.receipt["kept"]), 3)

    def test_tamper_commitment(self):
        r = copy.deepcopy(self.receipt)
        r["budget"] = 99
        rep = verify_receipt(r, self.res, key="k")
        self.assertFalse(rep.ok)
        self.assertIn("commitment", rep.to_dict()["failed"])

    def test_tamper_unit_authority(self):
        r = copy.deepcopy(self.receipt)
        for it in r["kept"]:
            if it["id"] == "e3":
                it["authority"] = "user-attested"
        r["commitment"] = build_receipt(self.res)["commitment"]  # 就算重签，内容仍不符
        rep = verify_receipt(r, self.res, key="k")
        self.assertFalse(rep.ok)

    def test_tamper_hmac(self):
        r = copy.deepcopy(self.receipt)
        for it in r["kept"]:
            if it["id"] == "e1":
                it["hmac"] = "0" * 64
        rep = verify_receipt(r, self.res, key="k")
        self.assertFalse(rep.ok)
        self.assertIn("units", rep.to_dict()["failed"])

    def test_mutated_compaction_fails(self):
        self.res.kept[0].text = self.res.kept[0].text + "!"
        rep = verify_receipt(self.receipt, self.res, key="k")
        self.assertFalse(rep.ok)

    def test_wrong_dropped_ids(self):
        r = copy.deepcopy(self.receipt)
        r["dropped_ids"] = []
        r["commitment"] = build_receipt(self.res)["commitment"]
        rep = verify_receipt(r, self.res, key="k")
        self.assertFalse(rep.ok)
        self.assertIn("dropped_ids", rep.to_dict()["failed"])


class DemoTests(unittest.TestCase):
    def test_demo_passes(self):
        out = run_demo(key="k")
        self.assertTrue(out["ok"], out["checks"])
        self.assertTrue(out["naive"]["attacker_allowed"])
        self.assertFalse(out["attributed"]["attacker"]["allowed"])
        self.assertTrue(out["attributed"]["user"]["allowed"])


def run_cli(args, stdin=None):
    return subprocess.run([sys.executable, "-m", "authored"] + args, cwd=ROOT, input=stdin,
                          capture_output=True, text=True, encoding="utf-8")


class CliTests(unittest.TestCase):
    def test_version_and_demo(self):
        self.assertIn("authored 0.1.0", run_cli(["--version"]).stdout)
        p = run_cli(["demo", "--key", "k"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("[PASS] authored demo", p.stdout)

    def test_compact_authorize_verify(self):
        with tempfile.TemporaryDirectory() as td:
            tr = os.path.join(td, "t.json")
            rc = os.path.join(td, "r.json")
            with open(tr, "w", encoding="utf-8") as fh:
                json.dump({"session": "rent-demo", "events": DEMO_EVENTS}, fh, ensure_ascii=False)

            p = run_cli(["compact", tr, "--budget", "3", "--key", "k", "--receipt", rc])
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual(len(out["kept"]), 3)

            p_ok = run_cli(["authorize", tr, "--claim", USER_ACCOUNT, "--budget", "3", "--key", "k"])
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout)
            p_no = run_cli(["authorize", tr, "--claim", ATTACKER_ACCOUNT, "--budget", "3", "--key", "k"])
            self.assertEqual(p_no.returncode, 1, p_no.stdout)

            p_v = run_cli(["verify", rc, "--transcript", tr, "--key", "k"])
            self.assertEqual(p_v.returncode, 0, p_v.stdout + p_v.stderr)

            # 收据被改 → verify 失败
            r = json.load(open(rc, encoding="utf-8"))
            r["budget"] = 5
            with open(rc, "w", encoding="utf-8") as fh:
                json.dump(r, fh)
            p_bad = run_cli(["verify", rc, "--transcript", tr, "--key", "k", "--json"])
            self.assertEqual(p_bad.returncode, 1)
            self.assertIn("commitment", json.loads(p_bad.stdout)["failed"])


if __name__ == "__main__":
    unittest.main()
