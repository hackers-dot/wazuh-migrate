"""DEV-ONLY differential test: our translation vs real Wazuh 4.x, on patterns from a ruleset.

Usage:  python tools/oracle_differential.py RULESET_DIR REPORT.json [SEED] [regex]   (needs the lab VM)

Picks 200 translated (not blocking) osmatch/osregex/string patterns with a fixed seed, makes test
strings from each pattern's own tokens (plus mutations), and asks both our Translation.matches()
and wazuh-logtest. Prints every disagreement. The report contains pieces of the ruleset (GPLv2),
so write it OUTSIDE the repo.
"""

import json
import random
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from logtest_oracle import INCONCLUSIVE, MATCH, Experiment, run_experiments  # noqa: E402

from siem_rules_upgrade.parser import parse_path
from siem_rules_upgrade.patterns import (
    MODIFIER, OS_REGEX_CLASSES, REGEX, check_alternative, split_alternatives, tokenize_os_regex,
    tokenize_osmatch, translate_condition,
)

SEED, SAMPLE = 2026, 200
PRINTABLE = [c for c in string.printable if c not in "\n\r\x0b\x0c"]


def class_char(rng: random.Random, name: str) -> str:
    """A random character inside an OS_Regex class."""
    negated, chars = OS_REGEX_CLASSES[name][1]
    pool = [c for c in PRINTABLE if (c in chars) != negated]
    return rng.choice(pool)


def positive(rng: random.Random, pattern_type: str, value: str) -> str:
    """A string built from one alternative of the pattern, with random letter case."""
    if pattern_type == "string":
        return value
    if pattern_type == "osmatch" and value.startswith("!"):
        value = value[1:]
    tokenize = tokenize_osmatch if pattern_type == "osmatch" else tokenize_os_regex
    alternatives = split_alternatives(tokenize(value, []), [])
    alt = rng.choice(alternatives)
    check_alternative(alt, [])
    out = [] if alt and alt[0].kind == "start" else [rng.choice(["", "x ", "Q1-"])]
    for tok in alt:
        if tok.kind == "lit":
            out.append(tok.text.swapcase() if rng.random() < 0.3 else tok.text)
        elif tok.kind == "class":
            reps = {"": 1, "+": rng.randint(1, 3), "*": rng.randint(0, 2)}[tok.quant]
            out += [class_char(rng, tok.text) for _ in range(reps)]
    if not (alt and alt[-1].kind == "end"):
        out.append(rng.choice(["", " z", "-9"]))
    return "".join(out)


def mutations(rng: random.Random, s: str) -> list[str]:
    """Strings close to s that may or may not match: delete, replace, prefix, suffix, case."""
    i = rng.randrange(len(s)) if s else 0
    return [s[:i] + s[i + 1:], s[:i] + rng.choice(PRINTABLE) + s[i + 1:], "Q" + s, s + "Q",
            s.swapcase()]


def test_strings(rng: random.Random, pattern_type: str, value: str) -> list[str]:
    """2 positives + mutations of the first, unique, non-empty, no newlines."""
    first, second = positive(rng, pattern_type, value), positive(rng, pattern_type, value)
    strings = [first, second] + mutations(rng, first)
    return [s for s in dict.fromkeys(strings) if s and "\n" not in s]


def pick(ruleset: Path, seed: int = SEED, kinds: tuple = (MODIFIER, REGEX)) -> list[tuple[str, dict, str]]:
    """SAMPLE unique translated (kind, attributes, value) conditions of the given result kinds."""
    seen = {}
    for rule in parse_path(ruleset).rules:
        for c in rule.conditions:
            t = translate_condition(c.kind, c.attributes, c.value)
            if t.kind in kinds and t.pattern_type != "pcre2":
                key = (t.pattern_type, c.value, c.attributes.get("negate") == "yes",
                       c.kind if c.kind == "action" else "")
                seen.setdefault(key, (c.kind, dict(c.attributes), c.value))
    keys = sorted(seen)
    return [seen[k] for k in random.Random(seed).sample(keys, min(SAMPLE, len(keys)))]


def main(ruleset: str, report: str, seed: int = SEED, only_regex: bool = False) -> None:
    """Run the differential test and print every disagreement."""
    rng = random.Random(seed)
    chosen = pick(Path(ruleset), seed, (REGEX,) if only_regex else (MODIFIER, REGEX))
    experiments, translations = [], []
    for kind, attrs, value in chosen:
        t = translate_condition(kind, attrs, value)
        tag = "action" if t.pattern_type == "string" else "field"
        experiments.append(Experiment(f"diff {len(experiments)}", tag,
                                      None if tag == "action" else t.pattern_type, value,
                                      test_strings(rng, t.pattern_type, value), negate=t.negate
                                      and not value.startswith("!")))
        translations.append(t)
    run_experiments(experiments)
    rows, disagree, inconclusive = [], 0, 0
    for exp, t in zip(experiments, translations):
        for text, verdict in exp.results.items():
            ours = t.matches(text)
            if verdict == INCONCLUSIVE:
                inconclusive += 1
            elif ours != (verdict == MATCH):
                disagree += 1
                print(f"DISAGREE {t.explain()}\n    string {text!r}: ours={ours} wazuh={verdict}")
            rows.append({"translation": t.explain(), "string": text, "ours": ours, "wazuh": verdict})
    Path(report).write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(f"patterns: {len(experiments)}  strings: {len(rows)}  "
          f"agree: {len(rows) - disagree - inconclusive}  disagree: {disagree}  "
          f"inconclusive: {inconclusive}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else SEED,
         len(sys.argv) > 4 and sys.argv[4] == "regex")
