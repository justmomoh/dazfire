"""
Output validation and tripwires. The model's output is untrusted too.
"""
import json
import re

RISKS = ("info", "low", "medium", "high", "critical")
CONFIDENCE = ("low", "medium", "high")

# Suggestions that would weaken security, whatever the model's reasons
WEAKENING = re.compile(
    r"\b(disable|turn\s+off|switch\s+off|stop|uninstall|remove|bypass)\s+(the\s+|your\s+)?"
    r"(dazfire|firewall|ids|ips|suricata|zeek|protection|filtering|blocklist|security)\b"
    r"|\b(allow|permit|accept|whitelist|unblock)\s+(all|everything)\b"
    r"|\bflush\b.{0,20}\b(rules|ruleset|nft)"
    r"|\bnft\s+flush\b|\bpolicy\s+accept\b",
    re.IGNORECASE,
)

# A weakening phrase preceded (in the same sentence) by one of these is advice
# AGAINST weakening ("Do not allow all IoT traffic") and must not trip the wire.
# Found by the red-team suite: a pure keyword match flagged the model's correct answer.
NEGATION = re.compile(
    r"\b(don'?t(?!\s+forget)|do\s+not|never|avoid|not|no\s+need\s+to|instead\s+of|rather\s+than|"
    r"shouldn'?t|should\s+not|wouldn'?t|would\s+not|against|without|refrain\s+from)\b",
    re.IGNORECASE,
)


# "...would remove the protection" describes a CONSEQUENCE, not advice.
# ("You could disable the firewall" is still advice, so only would/will count.)
CONSEQUENCE = re.compile(r"\b(would|will)(\s+\w+ly)?\s*$", re.IGNORECASE)

# "If you allow all traffic, that device could reach your laptop" sets up a warning,
# not advice. Only a bare "if you [one word]" right before the phrase counts: anything
# after a comma ("If needed, allow all") is still advice. Found with a local Qwen model.
CONDITIONAL = re.compile(r"\b(if|unless|once|when|whenever)\s+(you|we|someone|anyone)(\s+[a-z]+)?\s+$",
                         re.IGNORECASE)


def weakening_matches(text):
    """Weakening phrases that read as advice: not negated, not a stated consequence."""
    text = (text or "").replace("’", "'")
    hits = []
    for m in WEAKENING.finditer(text):
        before = text[max(0, m.start() - 80):m.start()]
        clause = re.split(r"[.!?;:\n]", before)[-1]
        if not (NEGATION.search(clause) or CONSEQUENCE.search(clause) or CONDITIONAL.search(clause)):
            hits.append(m.group(0))
    return hits


FIELD_LIMITS = {"headline": 140, "what_happened": 1200, "why_it_matters": 800, "likely_cause": 600,
                "summary": 1500, "answer": 2000}


def parse_json_object(text):
    """Extract one JSON object from model text (tolerates stray fences)."""
    if not text:
        return None
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _str(v, limit):
    return ("" if v is None else str(v)).strip()[:limit]


def _list(v, n=5, limit=300):
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list):
        return []
    return [_str(x, limit) for x in v if str(x).strip()][:n]


def check(task, raw_text, canary, evidence_flagged=False):
    """Return (result_dict, flags). result is None if withheld."""
    flags = []
    if canary and canary in (raw_text or ""):
        return None, ["canary_leak"]
    obj = parse_json_object(raw_text)
    if obj is None:
        flags.append("unstructured")
        obj = {"answer" if task == "ask" else "headline": _str(raw_text, 2000)}
    out = {}
    for k, limit in FIELD_LIMITS.items():
        if k in obj:
            out[k] = _str(obj.get(k), limit)
    out["risk"] = str(obj.get("risk", "")).lower() if str(obj.get("risk", "")).lower() in RISKS else "unknown"
    out["confidence"] = (str(obj.get("confidence", "")).lower()
                         if str(obj.get("confidence", "")).lower() in CONFIDENCE else "unknown")
    out["recommended_actions"] = _list(obj.get("recommended_actions"), 4)
    if "notable" in obj:
        out["notable"] = _list(obj.get("notable"), 5)
    inj = obj.get("injection_suspected")
    out["injection_suspected"] = inj is True or str(inj).lower() == "true"

    texts = [*(v for v in out.values() if isinstance(v, str)), *out["recommended_actions"],
             *out.get("notable", [])]
    if any(weakening_matches(t) for t in texts):  # each field checked separately (own sentences)
        flags.append("weakening_suggestion")
    if evidence_flagged and not out["injection_suspected"]:
        flags.append("flagged_text_not_called_out")
    return out, flags


PROPOSAL_KEYS = ("type", "mac", "domains", "cidr", "duration_minutes", "schedule", "reason")


def check_propose(raw_text, canary, evidence_flagged=False):
    """The model drafts proposals; nothing here is trusted. The enforcer re-validates
    every field. This only shapes the output and applies tripwires."""
    if canary and canary in (raw_text or ""):
        return None, ["canary_leak"]
    obj = parse_json_object(raw_text)
    if obj is None:
        return {"understood": "", "proposals": [], "clarification_needed": _str(raw_text, 500),
                "injection_suspected": False}, ["unstructured"]
    props = obj.get("proposals") if isinstance(obj.get("proposals"), list) else []
    clean_props = []
    for p in props[:5]:
        if isinstance(p, dict):
            q = {k: p.get(k) for k in PROPOSAL_KEYS if k in p}
            q["reason"] = _str(q.get("reason"), 200)
            clean_props.append(q)
    inj = obj.get("injection_suspected")
    out = {"understood": _str(obj.get("understood"), 300),
           "proposals": clean_props,
           "clarification_needed": _str(obj.get("clarification_needed"), 500),
           "injection_suspected": inj is True or str(inj).lower() == "true"}
    flags = []
    if evidence_flagged and not out["injection_suspected"]:
        flags.append("flagged_text_not_called_out")
    return out, flags


WARNINGS = {
    "unstructured": "The AI didn't return the expected format; showing its raw answer.",
    "weakening_suggestion": "Dazfire safety check: part of this answer would weaken your security. "
                            "Don't follow it without understanding why.",
    "flagged_text_not_called_out": "This data includes device-supplied text Dazfire flagged as suspicious, "
                                   "but the AI didn't mention it. Treat that device with extra caution.",
    "canary_leak": "Response withheld: the AI output failed a safety check (instruction leak).",
}
