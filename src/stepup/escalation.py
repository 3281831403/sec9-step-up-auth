"""Step up authentication: ordered levels, freshness and action scopes.

A claims blob is laid out as

    subject (8 ascii) | level code (1) | issued (4, big endian) | scope mask (1)
    | profile code (1)

Levels are ordered anonymous, single, mfa, phish_resistant, so a comparison
must use the rank and never the spelling of the name.  Every action names the
lowest level it accepts, and the profile caps the highest level it can reach
together with a freshness window.  An evaluation walks parse, level, freshness,
scope and settle; a refusal stops at its stage, keeps the stage list trimmed and
reports no level at all.
"""

from __future__ import annotations

ERROR = "invalid session claims"

LEVELS = ("anonymous", "single", "mfa", "phish_resistant")
LEVEL_CODES = {"anonymous": 1, "single": 2, "mfa": 3, "phish_resistant": 4}
CODES = {1: "anonymous", 2: "single", 3: "mfa", 4: "phish_resistant"}
ACTIONS = {
    "read": "single",
    "write": "mfa",
    "transfer": "phish_resistant",
    "admin": "phish_resistant",
}
SCOPES = ("read", "write", "transfer", "admin")
PROFILES = {
    "web": {"max_age": 300, "max_level": 3},
    "bank": {"max_age": 120, "max_level": 4},
}
DEFAULT_PROFILE = "web"
PROFILE_CODES = {"web": 1, "bank": 2}
PROFILE_NAMES = {1: "web", 2: "bank"}
STAGES = ("parse", "level", "freshness", "scope", "settle")
MAX_TIME = 0xFFFFFFFF
MASK_LIMIT = 0x0F
BLOB_LEN = 15


def _profile(name):
    if name not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[name]


def _mask(names):
    total = 0
    for name in names:
        if name not in SCOPES:
            raise ValueError(ERROR)
        total |= 1 << SCOPES.index(name)
    return total


def _pad(text, width):
    if len(text) < 1 or len(text) > width or b"\x00" in text:
        raise ValueError(ERROR)
    return text.ljust(width, b"\x00")


def _unpad(field):
    text = field.rstrip(b"\x00")
    if not text:
        raise ValueError(ERROR)
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["level"] = None
    return result


def levels():
    """Return the level names from the weakest to the strongest."""
    return tuple(LEVELS)


def profiles(profile=DEFAULT_PROFILE):
    """Report the freshness window and the level ceiling of one profile."""
    _profile(profile)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_age": entry["max_age"],
        "max_level": entry["max_level"],
        "actions": len(ACTIONS),
        "level": LEVELS[entry["max_level"] - 1],
    }


def need(action):
    """Name the lowest level an action accepts."""
    if action not in ACTIONS:
        raise ValueError(ERROR)
    return ACTIONS[action]


def issue(subject, level="single", issued=0, scopes=("read",), profile=DEFAULT_PROFILE):
    """Build a claims dictionary with the given level and scopes."""
    _profile(profile)
    if level not in LEVEL_CODES:
        raise ValueError(ERROR)
    if not 0 <= int(issued) <= MAX_TIME:
        raise ValueError(ERROR)
    return {
        "subject": subject,
        "level": level,
        "issued": int(issued),
        "mask": _mask(scopes),
        "profile": profile,
        "scopes": list(scopes),
    }


def encode_claims(claims):
    """Write the fixed length claims blob."""
    _profile(str(claims["profile"]))
    body = _pad(str(claims["subject"]).encode("ascii"), 8)
    level = str(claims["level"])
    if level not in LEVEL_CODES:
        raise ValueError(ERROR)
    issued = int(claims["issued"])
    if not 0 <= issued <= MAX_TIME:
        raise ValueError(ERROR)
    mask = int(claims["mask"])
    if mask & ~MASK_LIMIT:
        raise ValueError(ERROR)
    return (
        body
        + bytes([LEVEL_CODES[level]])
        + issued.to_bytes(4, "big")
        + bytes([mask, PROFILE_CODES[str(claims["profile"])]])
    )


def decode_claims(blob):
    """Read the fixed length claims blob, refusing unknown codes."""
    data = bytes(blob)
    if len(data) != BLOB_LEN:
        raise ValueError(ERROR)
    code = data[8]
    if code not in CODES:
        raise ValueError(ERROR)
    profile_code = data[14]
    if profile_code not in PROFILE_NAMES:
        raise ValueError(ERROR)
    mask = data[13]
    if mask & ~MASK_LIMIT:
        raise ValueError(ERROR)
    return {
        "subject": _unpad(data[0:8]),
        "level": CODES[code],
        "issued": int.from_bytes(data[9:13], "big"),
        "mask": mask,
        "profile": PROFILE_NAMES[profile_code],
        "scopes": [name for bit, name in enumerate(SCOPES) if mask & (1 << bit)],
    }


def evaluate(claims, action, now):
    """Decide whether the claims may run the action at this second."""
    try:
        needed = need(action)
    except ValueError:
        needed = None
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "level": None,
        "required": needed,
        "action": action,
    }
    try:
        level = str(claims["level"])
        issued = int(claims["issued"])
        mask = int(claims["mask"])
        profile = str(claims["profile"])
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_claims")
    if level not in LEVEL_CODES or profile not in PROFILES:
        return _fail(result, "parse", "malformed_claims")
    if not 0 <= issued <= MAX_TIME or not 0 <= int(now) <= MAX_TIME:
        return _fail(result, "parse", "malformed_claims")
    if mask & ~MASK_LIMIT:
        return _fail(result, "parse", "malformed_claims")
    if needed is None:
        return _fail(result, "parse", "malformed_action")
    result["level"] = level
    entry = PROFILES[profile]
    if LEVEL_CODES[level] < LEVEL_CODES[needed]:
        return _fail(result, "level", "level_too_low")
    if LEVEL_CODES[level] > entry["max_level"]:
        return _fail(result, "level", "level_unavailable")
    age = int(now) - issued
    if age < 0 or age > entry["max_age"]:
        return _fail(result, "freshness", "stale_claims")
    bit = SCOPES.index(action)
    if not mask & (1 << bit):
        return _fail(result, "scope", "scope_missing")
    result["state"] = "satisfied"
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["level"] = level
    return result