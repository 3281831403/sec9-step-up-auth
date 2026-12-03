"""Public smoke tests for step up authentication."""

from __future__ import annotations

import pytest

from stepup import (
    STAGES,
    decode_claims,
    encode_claims,
    evaluate,
    issue,
    levels,
    need,
    profiles,
)


def test_levels_are_ordered_and_profiles_own_their_window() -> None:
    assert levels() == ("anonymous", "single", "mfa", "phish_resistant")
    web = profiles()
    assert (web["max_age"], web["max_level"]) == (300, 3)
    assert web["level"] == "mfa"
    bank = profiles("bank")
    assert (bank["max_age"], bank["max_level"]) == (120, 4)
    assert bank["level"] == "phish_resistant"
    with pytest.raises(ValueError):
        profiles("mobile")


def test_actions_name_their_lowest_level() -> None:
    assert need("read") == "single"
    assert need("write") == "mfa"
    assert need("transfer") == "phish_resistant"
    assert need("admin") == "phish_resistant"
    with pytest.raises(ValueError):
        need("delete")


def test_claims_blob_is_fixed_length_and_coded() -> None:
    claims = issue("alice", "mfa", 1000, ("read", "write"), "bank")
    blob = encode_claims(claims)
    assert len(blob) == 15
    decoded = decode_claims(blob)
    assert (decoded["level"], decoded["profile"]) == ("mfa", "bank")
    assert decoded["scopes"] == ["read", "write"]
    assert decoded["issued"] == 1000
    assert encode_claims(decoded) == blob
    with pytest.raises(ValueError):
        decode_claims(blob[:8] + b"\x00" + blob[9:])
    with pytest.raises(ValueError):
        decode_claims(blob[:-1])
    reserved = bytearray(blob)
    reserved[13] |= 0x10
    with pytest.raises(ValueError):
        decode_claims(bytes(reserved))


def test_levels_compare_by_rank_not_by_spelling() -> None:
    low = issue("alice", "single", 1000, ("read", "write"))
    refused = evaluate(low, "write", 1100)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "level"
    assert refused["reason"] == "level_too_low"
    assert refused["stages"] == ["parse", "level"]
    assert refused["level"] is None
    assert refused["required"] == "mfa"
    strong = issue("alice", "mfa", 1000, ("read", "write"))
    assert evaluate(strong, "write", 1100)["state"] == "satisfied"
    assert evaluate(strong, "read", 1100)["level"] == "mfa"


def test_freshness_and_scope_are_separate_lines() -> None:
    claims = issue("alice", "mfa", 1000, ("read",))
    assert evaluate(claims, "read", 1300)["state"] == "satisfied"
    late = evaluate(claims, "read", 1301)
    assert late["stage"] == "freshness"
    assert late["reason"] == "stale_claims"
    assert late["stages"] == ["parse", "level", "freshness"]
    future = evaluate(issue("alice", "mfa", 2000, ("read",)), "read", 1500)
    assert future["stage"] == "freshness"
    bank = issue("alice", "phish_resistant", 1000, ("read",), "bank")
    missing = evaluate(bank, "transfer", 1100)
    assert missing["stage"] == "scope"
    assert missing["reason"] == "scope_missing"
    assert missing["stages"] == ["parse", "level", "freshness", "scope"]
    allowed = issue("alice", "phish_resistant", 1000, ("read", "transfer"), "bank")
    assert evaluate(allowed, "transfer", 1100)["state"] == "satisfied"
    assert evaluate(allowed, "transfer", 1100)["stages"] == list(STAGES)