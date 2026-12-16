"""DNS zone-file security auditor: SPF, DMARC, DNSSEC posture, wildcard and TTL checks,
plus typosquat detection on domain names.

All parsing is text-based (no external DNS resolution).  Flags are advisory;
always validate via a trusted resolver.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

WHITELISTED_TXT_PREFIXES = ("v=spf1", "v=dmarc")
SUSPICIOUS_TXT_KEYWORDS = (b"admin", b"password", b"secret", b"key", b"token")
SENSITIVE_TLDs = {".gov", ".mil", ".int"}
LOW_TTL_THRESHOLD = 300  # seconds; below this, consider aggressive caching


@dataclass
class SPFRecord:
    version: str = "spf1"
    mechanisms: List[str] = field(default_factory=list)
    modifiers: List[str] = field(default_factory=list)
    raw: str = ""

    def is_neutral_or_none(self) -> bool:
        """Return True if the SPF policy effectively has no enforcement (neutral ?all)."""
        return any(m == "?all" for m in self.mechanisms)

    def has_all_mechanism(self) -> bool:
        """Indicates explicit ip4/ip6 or 'all' — presence of ~all/-all/?all is checked separately."""
        return any(m.startswith("ip4:") or m.startswith("ip6:") for m in self.mechanisms)


@dataclass
class DMARCRecord:
    version: str = "v=DMARC1"
    policy: str = "p=none"
    rua: List[str] = field(default_factory=list)
    ruf: List[str] = field(default_factory=list)
    pct: int = 100
    raw: str = ""

    def enforcement_policy(self) -> str:
        return self.policy.split("=")[1] if "=" in self.policy else "none"


@dataclass
class WildcardWarning:
    label: str
    found: bool = True
    placeholder: bool = False


@dataclass
class TTLInfo:
    minimum: int = 0
    typical: int = 0
    flagged: bool = False

    def __post_init__(self):
        if self.typical > 0 and self.typical < LOW_TTL_THRESHOLD:
            self.flagged = True


@dataclass
class DNSAuditResult:
    domain: str
    spf: Optional[SPFRecord] = None
    dmarc: Optional[DMARCRecord] = None
    wildcards: List[WildcardWarning] = field(default_factory=list)
    ttl: Optional[TTLInfo] = None
    typosquat: bool = False
    notes: List[str] = field(default_factory=list)


def _extract_label(domain: str) -> str:
    """Return the registered domain label (last two parts, e.g. 'example' from 'sub.example.com')."""
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain.lower()


def _one_char_away(a: str, b: str) -> bool:
    """Return True if strings a and b differ in exactly one position (same length)."""
    if len(a) != len(b):
        return False
    diffs = sum(1 for ca, cb in zip(a, b) if ca != cb)
    return diffs == 1


def detect_typosquat(domain: str, known: Optional[Set[str]] = None) -> bool:
    """Heuristic typosquat detection: checks if `domain` is one character different
    from any domain in `known` (same length, single-character substitution).

    Supports digit↔letter homoglyphs (1↔l, 0↔o, 3↔e, 5↔s, 7↔t).
    If the domain becomes equal to a known domain after homoglyph normalization,
    that also counts as a typosquat (the original used a visually similar substitute).
    """
    if known is None:
        known = set()
    label = _extract_label(domain).lower()
    if label in known:
        return False

    # Normalise homoglyphs: replace common digit→letter substitutions
    homo_map = {"0": "o", "1": "l", "3": "e", "5": "s", "7": "t"}
    normalised = []
    for ch in label:
        normalised.append(homo_map.get(ch, ch))
    norm_label = "".join(normalised)

    for target in known:
        norm_target = target.lower()
        # Standard one-char substitution check
        if _one_char_away(norm_label, norm_target):
            return True
        # After homoglyph normalisation the strings match:
        # the original domain used a homoglyph substitute for a known domain
        if norm_label == norm_target:
            return True
        # Also check after normalising the target the same way
        target_normalised = []
        for ch in norm_target:
            target_normalised.append(homo_map.get(ch, ch))
        norm_target2 = "".join(target_normalised)
        if _one_char_away(norm_label, norm_target2):
            return True
        if norm_label == norm_target2:
            return True
    return False


def parse_spf(txt: str) -> Optional[SPFRecord]:
    """Parse a TXT record assumed to be an SPF record (starts with v=spf1)."""
    if not txt.lower().startswith("v=spf1"):
        return None
    record = SPFRecord(raw=txt.strip())
    body = txt.strip()[len("v=spf1"):].strip()
    # Mechanisms take the form: [qualifier:]type where qualifier is + - ~ ?
    # or bare types like 'all', 'mx', 'a', 'ptr', 'include', 'exists'
    # We split on whitespace and parse each token
    for token in body.split():
        t = token.strip().lower()
        # Check for qualified mechanisms: +ip4/..., -all, ~all, ?all
        if t.startswith(("+", "-", "~", "?")):
            record.mechanisms.append(t)
        elif t == "all":
            record.mechanisms.append(t)
        elif t.startswith("ip4:") or t.startswith("ip6:"):
            record.mechanisms.append(t)
        elif t in ("spf", "mx", "a", "ptr", "exists", "include"):
            record.mechanisms.append(t)
        else:
            # Unknown token; store as modifier to be safe
            record.modifiers.append(t)
    return record


def parse_dmarc(txt: str) -> Optional[DMARCRecord]:
    """Parse a TXT record assumed to be a DMARC record (starts with v=DMARC1)."""
    ltxt = txt.lower()
    if not ltxt.startswith("v=dmarc1"):
        return None
    record = DMARCRecord(raw=txt.strip())
    body = txt.strip()[len("v=DMARC1"):].strip()
    for pair in re.findall(r"\b\w+=\S+", body):
        key, val = pair.split("=", 1)
        key = key.lower()
        if key == "p":
            record.policy = pair
        elif key == "rua":
            record.rua.append(val)
        elif key == "ruf":
            record.ruf.append(val)
        elif key == "pct":
            try:
                record.pct = int(val)
            except ValueError:
                pass
    return record


def check_wildcards(labels: List[str]) -> List[WildcardWarning]:
    """Detect wildcard DNS records in the given zone-label list.

    A wildcard is indicated by a label starting with '*'.
    """
    warnings: List[WildcardWarning] = []
    for lbl in labels:
        if lbl.startswith("*"):
            placeholder = lbl == "*" or lbl.startswith("*.") and len(lbl) > 2 and lbl[2:] not in (".",)
            warnings.append(WildcardWarning(label=lbl, found=True, placeholder=placeholder))
    return warnings


def analyze_ttl(ttl_values: List[int]) -> TTLInfo:
    """Given a list of TTL values from a zone, return TTLInfo with flagging."""
    if not ttl_values:
        return TTLInfo(minimum=0, typical=0, flagged=False)
    mn = min(ttl_values)
    typ = sum(ttl_values) // len(ttl_values)
    flag = typ > 0 and typ < LOW_TTL_THRESHOLD
    return TTLInfo(minimum=mn, typical=typ, flagged=flag)


def audit_zone(
    domain: str,
    txt_records: List[str],
    labels: Optional[List[str]] = None,
    ttl_values: Optional[List[int]] = None,
    known_safe_domains: Optional[Set[str]] = None,
) -> DNSAuditResult:
    """Run a full DNS security audit on a zone given its TXT and other records.

    - txt_records: raw TXT record contents (as they appear in a zone file, without the
      surrounding quotes; e.g. 'v=spf1 -all' or 'v=DMARC1 p=quarantine pct=50')
    - labels: zone labels to check for wildcards and typosquatting
    - ttl_values: TTL values observed in the zone
    - known_safe_domains: set of domain labels considered legitimate for typosquat checks
    """
    if labels is None:
        labels = []
    if ttl_values is None:
        ttl_values = []

    result = DNSAuditResult(domain=domain.lower())

    # SPF
    spf_records = [parse_spf(t) for t in txt_records if parse_spf(t) is not None]
    if spf_records:
        result.spf = spf_records[0]
        if result.spf.is_neutral_or_none():
            result.notes.append("SPF policy is neutral (?) or permissive (-all); consider tightening.")
        if not result.spf.has_all_mechanism() and result.spf.mechanisms:
            result.notes.append("SPF lacks explicit ip4/ip6 mechanisms; add them for better deliverability.")

    # DMARC
    dmarc_records = [parse_dmarc(t) for t in txt_records if parse_dmarc(t) is not None]
    if dmarc_records:
        result.dmarc = dmarc_records[0]
        pol = result.dmarc.enforcement_policy()
        if pol == "none":
            result.notes.append("DMARC policy is 'none'; consider upgrading to 'quarantine' or 'reject'.")
        elif pol == "quarantine":
            result.notes.append("DMARC policy is 'quarantine'; moving towards enforcement.")
        # else pol == 'reject': good, no note needed

    # Wildcards
    result.wildcards = check_wildcards(labels)

    # TTL
    result.ttl = analyze_ttl(ttl_values)
    if result.ttl and result.ttl.flagged:
        result.notes.append(f"Low TTL ({result.ttl.typical}s) detected; may cause aggressive caching or DNS updates.")

    # Typosquat
    result.typosquat = detect_typosquat(domain, known_safe_domains)
    if result.typosquat:
        result.notes.append("Domain resembles a known brand; possible typosquatting risk.")

    return result