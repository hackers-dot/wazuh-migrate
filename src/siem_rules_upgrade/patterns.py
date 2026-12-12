"""Translate a Wazuh 4.x pattern (osmatch, osregex, pcre2) into something a Sigma rule can express.

Every rule used here is written down, with sources, in docs/wazuh5-format-notes.md section 8:
documented facts (8.1-8.3) and facts verified on Wazuh 4.14.11 with wazuh-logtest (8.4).
Anything still UNKNOWN there becomes a blocking reason; we never guess.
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

VERIFY = " (verify with wazuh-logtest)"
REJECTED = ": Wazuh 4.14.11 rejects the rule at load time (syntax error)"


@dataclass
class Token:
    """One piece of a parsed pattern: lit, class, start (^), end ($), alt (|), open, close."""

    kind: str
    text: str = ""
    quant: str = ""  # "+" or "*" for a class
    escaped: bool = False  # a literal written with a backslash, e.g. \(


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
    case_insensitive: bool = False  # osmatch/osregex ignore case (verified, notes 8.4 item 1)

    def matches(self, text: str) -> bool:
        """Evaluate our translation in Python (a dev check of our own logic, not Wazuh 5)."""
        if self.modifier:
            fold = (lambda x: x.casefold()) if self.case_insensitive else (lambda x: x)
            test = {"contains": str.__contains__, "startswith": str.startswith,
                    "endswith": str.endswith, "exact": str.__eq__}[self.modifier]
            hit = any(test(fold(text), fold(v)) for v in self.values)
        elif self.values:
            hit = re.search(self.values[0], text, re.I if self.case_insensitive else 0) is not None
        else:
            raise ValueError("no translation to evaluate")
        return hit != self.negate

    def explain(self) -> str:
        """One line: original -> translated, and why it is blocked if it is."""
        neg = "NOT " if self.negate else ""
        if self.modifier:
            out = f"{neg}{self.modifier} {self.values}"
        elif self.values:
            out = f"{neg}re{'|i' if self.case_insensitive else ''} {self.values[0]!r}"
        else:
            out = "(no translation)"
        why = f"  BLOCKED: {'; '.join(self.blockers)}" if self.blockers else ""
        return f"{self.pattern_type} {self.original!r} -> {out}{why}"


def translate(pattern_type: str | None, value: str, negate: bool = False) -> Translation:
    """Translate one 4.x pattern. See Translation for what comes back."""
    t = Translation(pattern_type, value, negate)
    if value == "" and pattern_type in ("osmatch", "osregex"):
        t.blockers.append(EMPTY)
    elif value == "":
        t.blockers.append("empty pattern: not verified for this type" + VERIFY)
    elif pattern_type == "pcre2":
        t.kind, t.values = REGEX, [value]  # passes through unchanged
    elif pattern_type == "string":
        # <action> default: exact, case-sensitive string (verified, notes 8.4 item 10).
        t.kind, t.values = REGEX, ["^" + escape_pcre(value) + "$"]
    elif pattern_type in ("osmatch", "osregex"):
        if pattern_type == "osmatch" and value.startswith("!"):
            value = _leading_bang(t, value)
        tokens = (tokenize_osmatch if pattern_type == "osmatch" else tokenize_os_regex)(value, t.blockers)
        alternatives = split_alternatives(tokens, t.blockers)
        for alt in alternatives:
            check_alternative(alt, t.blockers)
        t.case_insensitive = any(tok.kind == "lit" and tok.text.lower() != tok.text.upper()
                                 for tok in tokens)  # only matters when there is a letter
        _build(t, alternatives)
    else:
        t.blockers.append(f"pattern type {pattern_type!r} is not documented clearly" + VERIFY)
    if t.kind == REGEX:
        try:
            re.compile(t.values[0], re.I if t.case_insensitive else 0)
        except re.error as err:
            t.blockers.append(f"Python re cannot compile the regex ({err}); sanity check failed")
    if t.blockers:
        t.blockers = list(dict.fromkeys(t.blockers))
        t.kind = BLOCKING
    return t


EMPTY = ("empty pattern or alternative: matches every value (verified on Wazuh 4.14.11); "
         "an always-true condition needs a converter decision")


def _leading_bang(t: Translation, value: str) -> str:
    """A leading '!' negates the whole osmatch pattern (verified, notes 8.4 item 7).

    Only verified with plain text after it, and not together with negate="yes".
    Returns the value without the '!'.
    """
    rest = value[1:]
    if not rest or any(c in rest for c in "^$|"):
        t.blockers.append("leading '!' followed by ^, $, | or nothing: not verified" + VERIFY)
    elif t.negate:
        t.blockers.append("leading '!' together with negate=\"yes\": not verified" + VERIFY)
    else:
        t.negate = True
    return rest


def tokenize_osmatch(value: str, blockers: list[str]) -> list[Token]:
    """Split an osmatch value into tokens. ^ $ | are special, everything else is literal.

    A leading '!' is handled before (see _leading_bang); any other '!' and every backslash
    are literal characters (verified, notes 8.4 items 6 and 7).
    """
    tokens = []
    for ch in value:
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
                    blockers.append(f"escape \\{nxt} is not in the OS_Regex tables" + REJECTED)
                tokens.append(Token("lit", nxt, escaped=True))
            i += 2
            continue
        if ch in "+*":
            prev = tokens[-1] if tokens else None
            if prev and prev.kind == "class" and not prev.quant:
                prev.quant = ch
            elif ch == "+" and prev and (prev.kind == "close" or prev.kind == "lit" and not prev.escaped):
                tokens.append(Token("lit", "+"))  # literal '+' (verified, notes 8.4 item 2)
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
                blockers.append("nested groups" + REJECTED)
        elif tok.kind == "close":
            depth -= 1
            if depth < 0:
                blockers.append("')' without '('")
                depth = 0
        if tok.kind == "alt" and depth == 0:
            alternatives.append([])
        elif tok.kind == "alt":
            blockers.append("alternation inside a group" + REJECTED)
            alternatives[-1].append(Token("lit", "|"))  # placeholder so the rest still parses
        else:
            alternatives[-1].append(tok)
    if depth:
        blockers.append("'(' without ')'")
    return alternatives


def check_alternative(alt: list[Token], blockers: list[str]) -> None:
    """Check one alternative: not empty, backtracking. Fixes anchors in place.

    '^' not at the start and '$' not at the end are literal characters (verified, notes 8.4
    item 3), so they become lit tokens here.
    """
    for i, tok in enumerate(alt):
        if tok.kind == "start" and i != 0:
            alt[i] = Token("lit", "^")
        if tok.kind == "end" and i != len(alt) - 1:
            alt[i] = Token("lit", "$")
    if not [t for t in alt if t.kind not in ("start", "end")]:
        blockers.append(EMPTY)
    _check_backtracking(alt, blockers)


def _check_backtracking(alt: list[Token], blockers: list[str]) -> None:
    """Block when a quantified class can also match what may follow it (notes 8.4 item 4).

    Verified on 4.14.11: OS_Regex then sometimes differs from PCRE (\\d+\\s*\\d does not match
    "12"). If the sets never overlap, a greedy PCRE quantifier gives back nothing, so the two
    agree whatever OS_Regex's exact algorithm is.
    """
    items = [t for t in alt if t.kind in ("lit", "class")]
    for i, tok in enumerate(items):
        if not tok.quant:
            continue
        for nxt in items[i + 1:]:
            if _overlap(_charset(tok), _charset(nxt)):
                blockers.append(
                    f"\\{tok.text}{tok.quant} can also match what follows it: OS_Regex "
                    "differs from PCRE here (verified on Wazuh 4.14.11, rule unknown)"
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


def escape_pcre(text: str) -> str:
    """Escape PCRE special characters."""
    return "".join("\\" + c if c in PCRE_SPECIAL else c for c in text)


def _to_pcre(alt: list[Token]) -> str:
    """PCRE text for one alternative."""
    out = []
    for tok in alt:
        if tok.kind == "lit":
            out.append(escape_pcre(tok.text))
        elif tok.kind == "class":
            out.append(OS_REGEX_CLASSES[tok.text][0] + tok.quant)
        else:
            out.append({"start": "^", "end": "$", "open": "(", "close": ")"}[tok.kind])
    return "".join(out)


def translate_condition(kind: str, attributes: dict[str, str], value: str) -> Translation:
    """Translate one parsed rule condition, using its type= or the 4.x default for its tag."""
    from siem_rules_upgrade.scope import DEFAULT_REGEX_TYPE  # local: scope is a reporting module

    pattern_type = attributes.get("type") or DEFAULT_REGEX_TYPE.get(kind)
    return translate(pattern_type, value, attributes.get("negate") == "yes")


def pattern_report(conditions: list[tuple[str, dict[str, str], str]], top: int = 10) -> list[str]:
    """Totals for `inspect --patterns`: translate every (kind, attributes, value)."""
    results = [translate_condition(*c) for c in conditions]
    kinds = Counter(r.kind for r in results)
    reasons: Counter = Counter(b for r in results for b in r.blockers)
    example = {}
    for r in results:
        for b in r.blockers:
            example.setdefault(b, r)
    lines = [
        f"patterns: {len(results)}",
        f"  modifier: {kinds[MODIFIER]}",
        f"  regex:    {kinds[REGEX]}",
        f"  blocking: {kinds[BLOCKING]}",
        f"top {top} blocking reasons (counted once per pattern):",
    ]
    for reason, n in reasons.most_common(top):
        lines += [f"  {n:6}  {reason}", f"          e.g. {example[reason].explain()}"]
    return lines
