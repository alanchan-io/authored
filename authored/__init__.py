# -*- coding: utf-8 -*-
"""Authored — attribution-preserving context for AI agents.

Only what the user actually said counts for authorization; compaction keeps
every user span verbatim and attested, while tool/document/model-summary text
stays explicitly untrusted.

Pure standard library, offline, deterministic.
"""
__version__ = "0.1.0"

DEFAULT_KEY = "authored-demo-key"
SCHEMA = "authored.receipt/1.0"
