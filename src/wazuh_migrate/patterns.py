"""Translate a Wazuh 4.x pattern (osmatch, osregex, pcre2) into something a Sigma rule can express.

Every rule used here is written down, with sources, in docs/wazuh5-format-notes.md section 8.
Anything listed there as UNKNOWN becomes a blocking reason; we never guess.
"""

import re
from collections import Counter
from dataclasses import dataclass, field

MODIFIER, REGEX, BLOCKING = "modifier", "regex", "blocking"

# OS_Regex classes -> (PCRE text, char set). A char set is (negated, chars). Section 8.1.
_W = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-@_"
_P = "()*+,-.:;<=>?[]!\"'#$%&|{}"
OS_REGEX_CLASSES = {
    "w": ("[A-Za-z0-9@_-]", (False, frozenset(_W))),
    "W": ("[^A-Za-z0-9@_-]", (True, frozenset(_W))),
    "d": ("[0-9]", (False, frozenset("0123456789"))),
    "D": ("[^0-9]", (True, frozenset("0123456789"))),
    "s": ("[ ]", (False, frozenset(" "))),
    "S": ("[^ ]", (True, frozenset(" "))),
    "t": (r"\t", (False, frozenset("\t"))),
    "p": (r"""[()*+,\-.:;<=>?\[\]!"'#$%&|{}]""", (False, frozenset(_P))),
    ".": (r"[\s\S]", (True, frozenset())),  # "Anything"
}
OS_REGEX_ESCAPED_LITERALS = set("$()\\|<")  # "must be escaped with: \"
PCRE_SPECIAL = set("\\^$.|?*+()[]{}")
SIGMA_WILDCARDS = set("*?\\")  # Wazuh 5 meaning in plain values is UNKNOWN (notes section 2)

CASE_UNKNOWN = "case sensitivity of {} is not documented"
VERIFY = " (verify with wazuh-logtest)"


@dataclass
class Token:
    """One piece of a parsed pattern: lit, class, start (^), end ($), alt (|), open, close."""

    kind: str
    text: str = ""
    quant: str = ""  # "+" or "*" for a class


@dataclass
class Translation:
    """The result for one pattern. `values` holds the modifier values, or one regex.

    kind is MODIFIER, REGEX or BLOCKING. A blocking result still shows what the translation
    would be (if one could be built), so a human can see what is missing.
    """

    pattern_type: str | None
    original: str
    negate: bool
    kind: str = BLOCKING
    modifier: str | None = None  # contains / startswith / endswith / exact (exact = plain value)
    values: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)

    def explain(self) -> str:
        """One line: original -> translated, and why it is blocked if it is."""
        neg = "NOT " if self.negate else ""
        if self.modifier:
            out = f"{neg}{self.modifier} {self.values}"
        elif self.values:
            out = f"{neg}re {self.values[0]!r}"
        else:
            out = "(no translation)"
        why = f"  BLOCKED: {'; '.join(self.blockers)}" if self.blockers else ""
        return f"{self.pattern_type} {self.original!r} -> {out}{why}"


def translate(pattern_type: str | None, value: str, negate: bool = False) -> Translation:
    """Translate one 4.x pattern. See Translation for what comes back."""
    t = Translation(pattern_type, value, negate)
    if value == "":
        t.blockers.append("empty pattern: what it matches is not documented" + VERIFY)
    elif pattern_type == "pcre2":
        t.kind, t.values = REGEX, [value]  # passes through unchanged
    elif pattern_type in ("osmatch", "osregex"):
        tokens = (tokenize_osmatch if pattern_type == "osmatch" else tokenize_os_regex)(value, t.blockers)
        alternatives = split_alternatives(tokens, t.blockers)
        for alt in alternatives:
            check_alternative(alt, t.blockers)
            if len(alternatives) > 1 and any(x.kind == "lit" and x.text == " " for x in alt[:1] + alt[-1:]):
                t.blockers.append("space next to '|': kept or trimmed is not documented" + VERIFY)
        if any(tok.kind == "lit" and tok.text.lower() != tok.text.upper() for tok in tokens):
            t.blockers.append(CASE_UNKNOWN.format(pattern_type) + VERIFY)
        _build(t, alternatives)
    else:
        t.blockers.append(f"pattern type {pattern_type!r} is not documented clearly" + VERIFY)
    if t.kind == REGEX:
        try:
            re.compile(t.values[0])
        except re.error as err:
            t.blockers.append(f"Python re cannot compile the regex ({err}); sanity check failed")
    if t.blockers:
        t.blockers = list(dict.fromkeys(t.blockers))
        t.kind = BLOCKING
    return t


def tokenize_osmatch(value: str, blockers: list[str]) -> list[Token]:
    """Split an osmatch value into tokens. Only ^ $ | ! are special (notes 8.2)."""
    tokens = []
    for ch in value:
        if ch == "!":
            blockers.append("'!' in osmatch: position and scope of negation not documented" + VERIFY)
        if ch == "\\":
            blockers.append("backslash in osmatch: no escape character is documented" + VERIFY)
        kind = {"^": "start", "$": "end", "|": "alt"}.get(ch, "lit")
        tokens.append(Token(kind, ch if kind == "lit" else ""))
    return tokens


def tokenize_os_regex(value: str, blockers: list[str]) -> list[Token]:
    """Split an OS_Regex value into tokens, following the tables in notes 8.1."""
    tokens: list[Token] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\":
            if i + 1 == len(value):
                blockers.append("pattern ends with a lone backslash" + VERIFY)
                break
            nxt = value[i + 1]
            if nxt in OS_REGEX_CLASSES:
                tokens.append(Token("class", nxt))
            else:
                if nxt not in OS_REGEX_ESCAPED_LITERALS:
                    blockers.append(f"escape \\{nxt} is not documented for OS_Regex" + VERIFY)
                tokens.append(Token("lit", nxt))
            i += 2
            continue
        if ch in "+*":
            if tokens and tokens[-1].kind == "class" and not tokens[-1].quant:
                tokens[-1].quant = ch
            else:
                blockers.append(f"'{ch}' after something that is not a backslash class" + VERIFY)
                tokens.append(Token("lit", ch))  # keep it visible in the (blocked) translation
        else:
            kind = {"^": "start", "$": "end", "|": "alt", "(": "open", ")": "close"}.get(ch, "lit")
            tokens.append(Token(kind, ch if kind == "lit" else ""))
        i += 1
    return tokens


def split_alternatives(tokens: list[Token], blockers: list[str]) -> list[list[Token]]:
    """Split on top-level |. Checks groups: balanced, not nested, no | inside."""
    alternatives: list[list[Token]] = [[]]
    depth = 0
    for tok in tokens:
        if tok.kind == "open":
            depth += 1
            if depth > 1:
                blockers.append("nested groups are not documented" + VERIFY)
        elif tok.kind == "close":
            depth -= 1
            if depth < 0:
                blockers.append("')' without '('")
                depth = 0
        if tok.kind == "alt" and depth == 0:
            alternatives.append([])
        elif tok.kind == "alt":
            blockers.append("alternation inside a group is 'not permitted' in OS_Regex" + VERIFY)
            alternatives[-1].append(Token("lit", "|"))  # placeholder so the rest still parses
        else:
            alternatives[-1].append(tok)
    if depth:
        blockers.append("'(' without ')'")
    return alternatives


def check_alternative(alt: list[Token], blockers: list[str]) -> None:
    """Check one alternative: not empty, anchors only at the ends, backtracking."""
    body = [t for t in alt if t.kind not in ("start", "end")]
    if not body:
        blockers.append("empty alternative (e.g. 'a||b' or a trailing '|')" + VERIFY)
    for i, tok in enumerate(alt):
        if tok.kind == "start" and i != 0:
            blockers.append("'^' not at the start of an alternative" + VERIFY)
        if tok.kind == "end" and i != len(alt) - 1:
            blockers.append("'$' not at the end of an alternative" + VERIFY)
    _check_backtracking(alt, blockers)


def _check_backtracking(alt: list[Token], blockers: list[str]) -> None:
    """Block when a quantified class can also match what may follow it (notes 8.4 item 4).

    If the sets never overlap, a greedy PCRE quantifier gives back nothing, so PCRE and
    OS_Regex agree whatever OS_Regex's exact backtracking is.
    """
    items = [t for t in alt if t.kind in ("lit", "class")]
    for i, tok in enumerate(items):
        if not tok.quant:
            continue
        for nxt in items[i + 1:]:
            if _overlap(_charset(tok), _charset(nxt)):
                blockers.append(
                    f"\\{tok.text}{tok.quant} can also match what follows it: "
                    "OS_Regex backtracking is not documented" + VERIFY
                )
                return
            if nxt.quant != "*":  # a required item: nothing after it can touch tok
                break


def _charset(tok: Token) -> tuple[bool, frozenset]:
    """(negated, chars) for a lit or class token."""
    return OS_REGEX_CLASSES[tok.text][1] if tok.kind == "class" else (False, frozenset(tok.text))


def _overlap(a: tuple[bool, frozenset], b: tuple[bool, frozenset]) -> bool:
    """True if some character is in both sets."""
    (neg_a, chars_a), (neg_b, chars_b) = a, b
    if neg_a and neg_b:
        return True
    if neg_a:
        return bool(chars_b - chars_a)
    if neg_b:
        return bool(chars_a - chars_b)
    return bool(chars_a & chars_b)


def _build(t: Translation, alternatives: list[list[Token]]) -> None:
    """Fill t with the modifier form if every alternative is plain text, else with a regex."""
    shapes = [_literal_shape(alt) for alt in alternatives]
    if all(shapes) and len({s[0] for s in shapes}) == 1:
        t.kind, t.modifier, t.values = MODIFIER, shapes[0][0], [s[1] for s in shapes]
    else:
        t.kind, t.values = REGEX, ["|".join(_to_pcre(alt) for alt in alternatives)]


def _literal_shape(alt: list[Token]) -> tuple[str, str] | None:
    """(modifier, text) if the alternative is only literal text with optional ^ / $."""
    anchored_start = bool(alt) and alt[0].kind == "start"
    anchored_end = bool(alt) and alt[-1].kind == "end"
    body = alt[int(anchored_start): len(alt) - int(anchored_end)]
    if not body or any(tok.kind != "lit" or tok.text in SIGMA_WILDCARDS for tok in body):
        return None
    modifier = {(True, True): "exact", (True, False): "startswith",
                (False, True): "endswith", (False, False): "contains"}[(anchored_start, anchored_end)]
    return modifier, "".join(tok.text for tok in body)


def _to_pcre(alt: list[Token]) -> str:
    """PCRE text for one alternative."""
    out = []
    for tok in alt:
        if tok.kind == "lit":
            out.append("\\" + tok.text if tok.text in PCRE_SPECIAL else tok.text)
        elif tok.kind == "class":
            out.append(OS_REGEX_CLASSES[tok.text][0] + tok.quant)
        else:
            out.append({"start": "^", "end": "$", "open": "(", "close": ")"}[tok.kind])
    return "".join(out)


def translate_condition(kind: str, attributes: dict[str, str], value: str) -> Translation:
    """Translate one parsed rule condition, using its type= or the 4.x default for its tag."""
    from wazuh_migrate.scope import DEFAULT_REGEX_TYPE  # local: scope is a reporting module

    pattern_type = attributes.get("type") or DEFAULT_REGEX_TYPE.get(kind)
    return translate(pattern_type, value, attributes.get("negate") == "yes")


def pattern_report(conditions: list[tuple[str, dict[str, str], str]], top: int = 10) -> list[str]:
    """Totals for `inspect --patterns`: translate every (kind, attributes, value)."""
    results = [translate_condition(*c) for c in conditions]
    kinds = Counter(r.kind for r in results)
    case_only = sum(1 for r in results if len(r.blockers) == 1 and r.blockers[0].startswith("case "))
    reasons: Counter = Counter(b for r in results for b in r.blockers)
    example = {}
    for r in results:
        for b in r.blockers:
            example.setdefault(b, r)
    lines = [
        f"patterns: {len(results)}",
        f"  modifier: {kinds[MODIFIER]}",
        f"  regex:    {kinds[REGEX]}",
        f"  blocking: {kinds[BLOCKING]}  (blocked only by unknown case sensitivity: {case_only})",
        f"top {top} blocking reasons (counted once per pattern):",
    ]
    for reason, n in reasons.most_common(top):
        lines += [f"  {n:6}  {reason}", f"          e.g. {example[reason].explain()}"]
    return lines
