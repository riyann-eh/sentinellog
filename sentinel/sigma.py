"""A compact Sigma rule engine (supported subset).

This parses standard Sigma YAML rules and evaluates them against a single
normalized Event. It deliberately implements a well-defined subset of the Sigma
spec rather than the whole grammar; unsupported constructs raise
``UnsupportedSigma`` at load time so they fail loudly instead of silently
mis-matching.

Supported:
  - logsource (used only for coarse pre-filtering by product/service/category)
  - detection: named selections (maps and lists of maps)
  - field modifiers: contains, startswith, endswith, re, all, cidr(basic)
  - values: strings (case-insensitive), ints, '*' and '?' wildcards, lists (OR)
  - condition: and / or / not, parentheses, 'N of <pattern>', 'all of <pattern>',
    '1 of them', 'all of them', where <pattern> is a selection name or prefix*
  - level -> severity, tags -> MITRE technique IDs

Not supported (raises UnsupportedSigma): aggregations with '| count(...) >',
near/temporal correlation (handled by the correlation engine instead),
base64/utf16 and other value transforms.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

LEVEL_SEVERITY = {
    "informational": 10,
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 90,
}


class UnsupportedSigma(Exception):
    """Raised when a rule uses a construct this engine does not implement."""


class SigmaParseError(Exception):
    pass


# --------------------------------------------------------------------------
# Field access + value matching
# --------------------------------------------------------------------------

# Optional aliases: Sigma taxonomy name -> our native field name(s).
FIELD_ALIASES: dict[str, list[str]] = {
    "User": ["TargetUserName", "SubjectUserName", "User"],
    "SourceIp": ["IpAddress", "SourceIp"],
    "DestinationIp": ["DestinationIp"],
    "CommandLine": ["CommandLine"],
    "Image": ["NewProcessName", "Image"],
}


def get_event_field(event, name: str) -> Any:
    """Look up a field on an Event, honoring native names then aliases.

    `event` is a sentinel.models.Event. We check its native `fields` dict first
    (exact, then case-insensitive), then known aliases, then a few normalized
    attributes so rules can also reference src_ip/target_user/outcome.
    """
    fields = event.fields

    if name in fields:
        return fields[name]

    lowered = {k.lower(): v for k, v in fields.items()}
    if name.lower() in lowered:
        return lowered[name.lower()]

    for alias in FIELD_ALIASES.get(name, []):
        if alias in fields:
            return fields[alias]
        if alias.lower() in lowered:
            return lowered[alias.lower()]

    # normalized attributes
    norm = {
        "src_ip": event.src_ip,
        "target_user": event.target_user,
        "outcome": event.outcome,
        "host": event.host,
        "source": event.source,
    }
    if name.lower() in norm:
        return norm[name.lower()]
    return None


def _as_str(value: Any) -> str:
    return "" if value is None else str(value)


def _match_scalar(actual: Any, expected: Any, modifier: str | None) -> bool:
    """Match one actual value against one expected value under a modifier."""
    if modifier == "re":
        return re.search(str(expected), _as_str(actual), re.IGNORECASE) is not None

    if modifier == "cidr":
        try:
            net = ipaddress.ip_network(str(expected), strict=False)
            return ipaddress.ip_address(_as_str(actual)) in net
        except ValueError:
            return False

    a = _as_str(actual)
    e = _as_str(expected)

    if modifier == "contains":
        return e.lower() in a.lower()
    if modifier == "startswith":
        return a.lower().startswith(e.lower())
    if modifier == "endswith":
        return a.lower().endswith(e.lower())

    # plain match: support '*' and '?' wildcards, else case-insensitive equality
    if "*" in e or "?" in e:
        return fnmatch.fnmatch(a.lower(), e.lower())
    # numeric equality when both look numeric
    if isinstance(expected, (int, float)) and not isinstance(actual, bool):
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return a == e
    return a.lower() == e.lower()


def _match_field(event, field_spec: str, expected: Any) -> bool:
    """Match a single 'Field' or 'Field|modifier' spec against the event."""
    parts = field_spec.split("|")
    field_name = parts[0]
    modifiers = parts[1:]

    use_all = "all" in modifiers
    value_mods = [m for m in modifiers if m in ("contains", "startswith", "endswith", "re", "cidr")]
    modifier = value_mods[0] if value_mods else None

    actual = get_event_field(event, field_name)

    # expected can be a list -> OR by default, AND when |all is present
    if isinstance(expected, list):
        results = [_match_scalar(actual, item, modifier) for item in expected]
        return all(results) if use_all else any(results)
    return _match_scalar(actual, expected, modifier)


def _match_selection(event, selection: Any) -> bool:
    """A selection is a map (all keys AND) or a list of maps (any map OR)."""
    if isinstance(selection, list):
        return any(_match_selection(event, item) for item in selection)
    if isinstance(selection, dict):
        return all(_match_field(event, k, v) for k, v in selection.items())
    # a bare keyword selection (list of strings) matches against raw text
    if isinstance(selection, str):
        return selection.lower() in _as_str(event.raw).lower()
    return False


# --------------------------------------------------------------------------
# Condition parsing (recursive descent over a small token stream)
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\(|\)|\b(?:and|or|not|of|them|all)\b|[A-Za-z0-9_*]+", re.IGNORECASE)


@dataclass
class _Node:
    kind: str                       # 'and' | 'or' | 'not' | 'sel' | 'agg'
    children: list["_Node"] = field(default_factory=list)
    name: str = ""                  # for 'sel': selection name
    quant: str = ""                 # for 'agg': '1' | 'all' | number
    pattern: str = ""               # for 'agg': selection pattern or 'them'


class _ConditionParser:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str | None:
        tok = self._peek()
        if tok is not None:
            self.pos += 1
        return tok

    def parse(self) -> _Node:
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise SigmaParseError(f"Unexpected token near: {self.tokens[self.pos:]}")
        return node

    def _parse_or(self) -> _Node:
        node = self._parse_and()
        while (self._peek() or "").lower() == "or":
            self._next()
            node = _Node("or", [node, self._parse_and()])
        return node

    def _parse_and(self) -> _Node:
        node = self._parse_not()
        while (self._peek() or "").lower() == "and":
            self._next()
            node = _Node("and", [node, self._parse_not()])
        return node

    def _parse_not(self) -> _Node:
        if (self._peek() or "").lower() == "not":
            self._next()
            return _Node("not", [self._parse_not()])
        return self._parse_atom()

    def _parse_atom(self) -> _Node:
        tok = self._peek()
        if tok == "(":
            self._next()
            node = self._parse_or()
            if self._next() != ")":
                raise SigmaParseError("Missing closing parenthesis")
            return node

        # aggregate: ('1'|'all'|N) 'of' (pattern|them)
        if tok is not None and (tok.lower() == "all" or tok.isdigit()):
            quant = self._next()
            if (self._peek() or "").lower() == "of":
                self._next()
                pattern = self._next()
                if pattern is None:
                    raise SigmaParseError("Expected selection pattern after 'of'")
                return _Node("agg", quant=quant, pattern=pattern)
            # 'all' used as a bare selection name is invalid here
            raise SigmaParseError(f"Expected 'of' after '{quant}'")

        # plain selection name
        name = self._next()
        if name is None:
            raise SigmaParseError("Unexpected end of condition")
        if name.lower() in ("and", "or", "not", "of"):
            raise SigmaParseError(f"Unexpected keyword '{name}' where a selection was expected")
        return _Node("sel", name=name)


def parse_condition(condition: str) -> _Node:
    tokens = _TOKEN_RE.findall(condition)
    if not tokens:
        raise SigmaParseError(f"Empty condition: {condition!r}")
    return _ConditionParser(tokens).parse()


# --------------------------------------------------------------------------
# Rule object
# --------------------------------------------------------------------------

@dataclass
class SigmaRule:
    rule_id: str
    title: str
    severity: int
    level: str
    logsource: dict[str, Any]
    selections: dict[str, Any]
    condition_ast: _Node
    condition_str: str
    mitre: list[str]
    description: str
    enabled: bool = True
    source_file: str = ""

    def _selection_names(self) -> list[str]:
        return list(self.selections.keys())

    def _eval(self, node: _Node, event) -> bool:
        if node.kind == "and":
            return all(self._eval(c, event) for c in node.children)
        if node.kind == "or":
            return any(self._eval(c, event) for c in node.children)
        if node.kind == "not":
            return not self._eval(node.children[0], event)
        if node.kind == "sel":
            if node.name.lower() == "them":
                return any(_match_selection(event, s) for s in self.selections.values())
            if node.name not in self.selections:
                raise SigmaParseError(f"Unknown selection '{node.name}' in {self.rule_id}")
            return _match_selection(event, self.selections[node.name])
        if node.kind == "agg":
            names = self._resolve_pattern(node.pattern)
            results = [_match_selection(event, self.selections[n]) for n in names]
            if node.quant.lower() == "all":
                return all(results) if results else False
            try:
                need = int(node.quant)
            except ValueError:
                need = 1
            return sum(1 for r in results if r) >= need
        raise SigmaParseError(f"Unknown node kind: {node.kind}")

    def _resolve_pattern(self, pattern: str) -> list[str]:
        if pattern.lower() == "them":
            return self._selection_names()
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            return [n for n in self._selection_names() if n.startswith(prefix)]
        return [pattern] if pattern in self.selections else []

    def matches(self, event) -> bool:
        """Cheap logsource pre-filter, then full condition evaluation."""
        if not self.enabled:
            return False
        if not self._logsource_ok(event):
            return False
        return self._eval(self.condition_ast, event)

    def _logsource_ok(self, event) -> bool:
        """Coarse pre-filter so Windows rules skip non-Windows events, etc."""
        service = (self.logsource.get("service") or "").lower()
        category = (self.logsource.get("category") or "").lower()
        src = event.source.lower()
        etype = event.event_type.lower()

        if service == "security" and "security" not in src:
            return False
        if service == "sysmon" and "sysmon" not in src:
            return False
        if service in ("powershell", "powershell-classic") and "powershell" not in src:
            return False
        if category == "process_creation" and etype != "process":
            return False
        if category == "network_connection" and etype != "network":
            return False
        return True


def _extract_mitre(tags: Iterable[str]) -> list[str]:
    """Pull ATT&CK technique IDs (e.g. T1110, T1098.001) from Sigma tags."""
    out: list[str] = []
    for tag in tags or []:
        t = str(tag).lower()
        m = re.search(r"t(\d{4})(\.\d{3})?", t)
        if m:
            out.append("T" + m.group(1) + (m.group(2) or ""))
    return out


def load_rule_dict(data: dict, source_file: str = "") -> SigmaRule:
    if "detection" not in data:
        raise UnsupportedSigma(f"Rule missing 'detection': {source_file}")

    detection = dict(data["detection"])
    condition = detection.pop("condition", None)
    if condition is None:
        raise UnsupportedSigma(f"Rule missing detection.condition: {source_file}")
    if isinstance(condition, list):
        raise UnsupportedSigma(f"List conditions (aggregation) unsupported: {source_file}")
    if "|" in condition and re.search(r"\|\s*count", condition):
        raise UnsupportedSigma(f"Count aggregation unsupported (use correlation): {source_file}")

    # remaining keys in detection are named selections (timeframe handled elsewhere)
    detection.pop("timeframe", None)
    selections = detection

    level = str(data.get("level", "medium")).lower()
    severity = LEVEL_SEVERITY.get(level, 50)

    return SigmaRule(
        rule_id=str(data.get("id") or data.get("title") or source_file),
        title=str(data.get("title", "Untitled rule")),
        severity=severity,
        level=level,
        logsource=data.get("logsource", {}) or {},
        selections=selections,
        condition_ast=parse_condition(condition),
        condition_str=condition,
        mitre=_extract_mitre(data.get("tags", [])),
        description=str(data.get("description", "")),
        source_file=source_file,
    )


def load_rules_from_dir(rules_dir: str | Path, disabled: set[str] | None = None) -> list[SigmaRule]:
    """Load all .yml/.yaml rules under a directory. Skips unsupported rules."""
    disabled = disabled or set()
    rules_dir = Path(rules_dir)
    rules: list[SigmaRule] = []
    errors: list[str] = []

    for path in sorted(rules_dir.rglob("*.y*ml")):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                docs = list(yaml.safe_load_all(fh))
            for doc in docs:
                if not doc:
                    continue
                rule = load_rule_dict(doc, source_file=str(path.name))
                if rule.rule_id in disabled or rule.title in disabled:
                    rule.enabled = False
                rules.append(rule)
        except UnsupportedSigma as exc:
            errors.append(f"[skip] {path.name}: {exc}")
        except (SigmaParseError, yaml.YAMLError) as exc:
            errors.append(f"[error] {path.name}: {exc}")

    if errors:
        for e in errors:
            print(f"sigma loader: {e}")
    return rules
