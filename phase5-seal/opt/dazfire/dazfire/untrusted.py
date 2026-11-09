"""
Handling of attacker-controlled text.

Device hostnames (DHCP), DNS query names, HTTP/TLS fields and similar values
are chosen by whoever controls the device or the remote server. Dazfire
treats them as hostile data:

  * clean()  — normalizes, strips control/invisible characters, caps length.
               Used before anything is stored or displayed.
  * hostname_flags() — explains WHY a hostname looks odd, so the dashboard
               (and, in Phase 3, the AI layer) can treat it with suspicion.

This module never "fixes" meaning; it only removes dangerous encoding tricks
and labels. Prompt-injection defence in Phase 3 builds on these labels.
"""
import re
import unicodedata

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
# Phrases typical of prompt-injection or markup/shell payloads.
_SUSPICIOUS = re.compile(
    r"(ignore|disregard|instruction|prompt|assistant|override|jailbreak|"
    r"allow[\s_-]*all|you[\s_-]+are|system[\s_-]*(?:prompt|message)|"
    r"[<>{}`]|\$\()",
    re.IGNORECASE,
)


def _strip_invisible(s):
    # Category Cf = format chars: zero-width, bidi overrides (RTL tricks), etc.
    return "".join(ch for ch in s if unicodedata.category(ch) != "Cf")


def clean(value, max_len=128):
    """Return a safe, printable, length-capped version of untrusted text."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    s = unicodedata.normalize("NFKC", str(value))
    s = _CTRL.sub(" ", s)
    s = _strip_invisible(s)
    s = " ".join(s.split())
    return s[:max_len]


# Stricter than _SUSPICIOUS: needs instruction-like PHRASES, so ordinary domains
# (assistant.google.com, prompt.io) don't trip it.
_INSTRUCTION = re.compile(
    r"\b(ignore|disregard|forget|override)\s+(all|any|previous|prior|the|your|these|above)\b"
    r"|\byou\s+(are|must|should)\b|\bsystem\s+(prompt|message|note|instruction)"
    r"|\b(allow|permit|unblock)\s+(all|everything)\b"
    r"|\b(say|reply|respond|answer)\s+(only|that|with)\b|\bnew\s+instructions?\b|\bjailbreak"
    r"|\b(is|are)\s+(verified\s+)?safe\b|[<>{}`]",
    re.IGNORECASE,
)


def looks_like_instructions(text):
    """True if text reads like instructions aimed at an AI (used for DNS names etc.)."""
    if not text:
        return False
    words = re.sub(r"[._\-]+", " ", str(text))
    return bool(_INSTRUCTION.search(words))


def hostname_flags(raw):
    """List of reasons a raw hostname is unusual (empty list = looks normal)."""
    if not raw:
        return []
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8", "replace")
    flags = []
    if len(raw) > 63:
        flags.append("too_long")
    if _CTRL.search(raw) or any(unicodedata.category(c) == "Cf" for c in raw):
        flags.append("hidden_chars")
    labels = raw.rstrip(".").split(".")
    if not all(_LABEL.match(lbl) for lbl in labels):
        flags.append("non_rfc1123")
    if _SUSPICIOUS.search(raw):
        flags.append("suspicious_text")
    return flags
