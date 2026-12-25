# -*- coding: utf-8 -*-
"""Authored CLI — attribution-preserving context for AI agents."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .authorize import authorize
from .compact import CompactionResult, compact
from .demo import format_demo, run_demo
from .receipt import build_receipt, verify_receipt


def _load_transcript(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return {"session": "", "events": data}
    return data


def cmd_demo(args) -> int:
    out = run_demo(key=args.key, budget=args.budget)
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(format_demo(out))
    return 0 if out["ok"] else 1


def cmd_compact(args) -> int:
    data = _load_transcript(args.transcript)
    res = compact(data.get("events", []), budget=args.budget, key=args.key,
                  session=data.get("session", ""))
    if args.receipt:
        with open(args.receipt, "w", encoding="utf-8") as fh:
            json.dump(build_receipt(res), fh, ensure_ascii=False, indent=2)
    print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    return 0


def cmd_authorize(args) -> int:
    data = _load_transcript(args.transcript)
    res = compact(data.get("events", []), budget=args.budget, key=args.key,
                  session=data.get("session", ""))
    d = authorize(res, args.claim, key=args.key)
    print(json.dumps(d.to_dict(), ensure_ascii=False, indent=2))
    return 0 if d.allowed else 1


def cmd_verify(args) -> int:
    with open(args.receipt, "r", encoding="utf-8") as fh:
        receipt = json.load(fh)
    data = _load_transcript(args.transcript)
    res = compact(data.get("events", []), budget=int(receipt.get("budget", 0)), key=args.key,
                  session=data.get("session", ""))
    rep = verify_receipt(receipt, res, key=args.key)
    if args.json:
        print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2))
    else:
        for c in rep.checks:
            print("[%s] %s %s" % ("PASS" if c["ok"] else "FAIL", c["name"], c["detail"]))
        print("[%s] receipt verification" % ("PASS" if rep.ok else "FAIL"))
    return 0 if rep.ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="authored",
                                description="Attribution-preserving context for AI agents (offline, stdlib).")
    p.add_argument("--version", action="version", version="authored " + __version__)
    sub = p.add_subparsers(dest="command")

    d = sub.add_parser("demo", help="reproduce arXiv:2611.32194 failure mode")
    d.add_argument("--budget", type=int, default=3)
    d.add_argument("--key")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=cmd_demo)

    c = sub.add_parser("compact", help="attribution-preserving compaction")
    c.add_argument("transcript")
    c.add_argument("--budget", type=int, default=3)
    c.add_argument("--key")
    c.add_argument("--receipt", help="write receipt JSON to this path")
    c.set_defaults(fn=cmd_compact)

    a = sub.add_parser("authorize", help="allow a claim only if the user attested it")
    a.add_argument("transcript")
    a.add_argument("--claim", required=True, help="e.g. an account number or amount")
    a.add_argument("--budget", type=int, default=3)
    a.add_argument("--key")
    a.set_defaults(fn=cmd_authorize)

    v = sub.add_parser("verify", help="verify a compaction receipt")
    v.add_argument("receipt")
    v.add_argument("--transcript", required=True)
    v.add_argument("--key")
    v.add_argument("--json", action="store_true")
    v.set_defaults(fn=cmd_verify)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    p = build_parser()
    args = p.parse_args(argv)
    if not hasattr(args, "fn"):
        p.print_help()
        return 0
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
