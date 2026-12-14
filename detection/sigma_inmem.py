"""Evaluate Sigma rules in Python, on an event's original field names (no query conversion).

Why not convert to OpenSearch queries like engine.py: SigmaHQ rules need case-insensitive
matching on very long values (encoded PowerShell command lines are 10-18 KB). Lucene keyword
fields are case-sensitive and stop indexing long values, so a converted query silently misses
exactly the attack events. Here pySigma parses each rule into its condition tree and we walk
that tree against the event, with Sigma's own semantics (wildcards, modifiers, case-insensitive).

Supported: AND / OR / NOT, field = string (with wildcards and all string modifiers pySigma
resolves: contains, startswith, endswith, all, windash, base64offset, ...), regex (re modifier),
numbers, booleans, null, CIDR, and keywords (searched in the raw event). A rule using anything
else is skipped at load time and listed, never half-evaluated.
"""
import glob, ipaddress, os, re, warnings
warnings.filterwarnings("ignore")
from sigma.rule import SigmaRule
from sigma.conditions import (ConditionAND, ConditionOR, ConditionNOT,
                              ConditionFieldEqualsValueExpression, ConditionValueExpression)
from sigma.types import (SigmaString, SigmaRegularExpression, SigmaNumber, SigmaNull,
                         SigmaCIDRExpression, SigmaBool, SigmaExpansion, SigmaFieldReference)

LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

class Unsupported(Exception):
    pass

def _regex_flags(v):
    fl = 0
    for f in getattr(v, "flags", None) or ():
        fl |= {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}.get(getattr(f, "name", str(f)), 0)
    return fl

def _compile(node):
    """Condition tree -> Python predicate(fields, raw). Raises Unsupported for anything unknown."""
    if isinstance(node, ConditionAND):
        parts = [_compile(a) for a in node.args]
        return lambda f, r: all(p(f, r) for p in parts)
    if isinstance(node, ConditionOR):
        parts = [_compile(a) for a in node.args]
        return lambda f, r: any(p(f, r) for p in parts)
    if isinstance(node, ConditionNOT):
        part = _compile(node.args[0])
        return lambda f, r: not part(f, r)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        field, v = node.field, node.value
        if isinstance(v, SigmaNull):
            return lambda f, r: f.get(field) in (None, "")
        if isinstance(v, SigmaString):
            rx = re.compile(str(v.to_regex().regexp), re.I | re.S)
            return lambda f, r: (x := f.get(field)) is not None and rx.fullmatch(str(x)) is not None
        if isinstance(v, SigmaExpansion):          # e.g. windash: '-enc' also as '/enc', en dash, ...
            parts = [_compile(ConditionFieldEqualsValueExpression(field, x)) for x in v.values]
            return lambda f, r: any(p(f, r) for p in parts)
        if isinstance(v, SigmaFieldReference):     # fieldref: compare with another field of the event
            other = v.field
            return lambda f, r: f.get(field) is not None and str(f.get(field)).lower() == str(f.get(other, "")).lower()
        if isinstance(v, SigmaRegularExpression):
            rx = re.compile(str(v.regexp), _regex_flags(v))
            return lambda f, r: (x := f.get(field)) is not None and rx.search(str(x)) is not None
        if isinstance(v, SigmaNumber):
            want = str(v.number)
            return lambda f, r: (x := f.get(field)) is not None and str(x).strip() == want
        if isinstance(v, SigmaBool):
            want = str(v.boolean).lower()
            return lambda f, r: (x := f.get(field)) is not None and str(x).lower() == want
        if isinstance(v, SigmaCIDRExpression):
            net = v.network
            def cidr(f, r):
                try:
                    return ipaddress.ip_address(str(f.get(field))) in net
                except ValueError:
                    return False
            return cidr
        raise Unsupported(f"value type {type(v).__name__}")
    if isinstance(node, ConditionValueExpression):
        if isinstance(node.value, SigmaString):
            rx = re.compile(str(node.value.to_regex().regexp), re.I | re.S)
            return lambda f, r: rx.search(r or "") is not None
        raise Unsupported("keyword type")
    raise Unsupported(f"node {type(node).__name__}")

class Rule:
    def __init__(self, sigma_rule, path):
        self.rule, self.path = sigma_rule, path
        self.id, self.title = str(sigma_rule.id), sigma_rule.title
        self.level = str(sigma_rule.level).split(".")[-1].lower() if sigma_rule.level else "medium"
        tags = [f"{t.namespace}.{t.name}".lower() for t in sigma_rule.tags or []]
        self.techniques = sorted({t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)})
        self.tactics = sorted({t.split(".", 1)[1].replace("_", "-") for t in tags
                               if t.startswith("attack.") and not re.fullmatch(r"attack\.[tgs]\d{4}(\.\d{3})?", t)})
        self.predicates = [_compile(c.parse()) for c in sigma_rule.detection.parsed_condition]

    def matches(self, fields, raw=""):
        return any(p(fields, raw) for p in self.predicates)

def load_rules(directory, category=None, product=None, min_level="informational"):
    """-> (rules, skipped) with skipped = [(path, reason)]."""
    rules, skipped = [], []
    for path in sorted(glob.glob(os.path.join(directory, "**", "*.yml"), recursive=True)):
        try:
            with open(path, encoding="utf-8") as fh:
                r = SigmaRule.from_yaml(fh.read())
        except Exception as e:
            skipped.append((path, f"parse: {str(e)[:80]}")); continue
        if category and r.logsource.category != category or product and r.logsource.product != product:
            continue
        status = str(r.status).split(".")[-1].lower() if r.status else ""
        if status in ("deprecated", "unsupported"):
            skipped.append((path, status)); continue
        try:
            rule = Rule(r, path)
        except Exception as e:
            skipped.append((path, f"unsupported: {str(e)[:80]}")); continue
        if LEVELS.get(rule.level, 2) < LEVELS[min_level]:
            continue
        rules.append(rule)
    return rules, skipped
