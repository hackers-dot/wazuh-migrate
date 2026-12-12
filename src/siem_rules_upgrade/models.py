"""Plain data classes that hold parsed Wazuh 4.x rules."""

from dataclasses import dataclass, field
from pathlib import Path

# Severity of an unsupported item.
BLOCKING = "blocking"  # changes what the rule detects: cannot convert faithfully yet
NOTE = "note"  # only affects output/metadata: detection logic is unchanged


@dataclass
class Condition:
    """One matching condition inside a rule, e.g. <match>, <srcip> or <field name="...">."""

    kind: str
    name: str | None
    value: str
    attributes: dict[str, str] = field(default_factory=dict)


@dataclass
class Unsupported:
    """Something in a rule we do not convert yet, with why and how much it matters."""

    reason: str
    severity: str  # BLOCKING or NOTE


@dataclass
class ParseIssue:
    """A parse error or warning, for one rule (rule_id set) or a whole file (rule_id None)."""

    source_file: str
    rule_id: str | None
    reason: str


@dataclass
class Rule:
    """One Wazuh 4.x <rule>, with everything we could not handle listed in `unsupported`."""

    id: int
    level: int
    description: str = ""
    if_sid: list[int] = field(default_factory=list)
    if_group: list[str] = field(default_factory=list)
    conditions: list[Condition] = field(default_factory=list)
    mitre_ids: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    options: dict[str, str] = field(default_factory=dict)
    info: list[tuple[str | None, str]] = field(default_factory=list)  # (type attribute, text)
    unsupported: list[Unsupported] = field(default_factory=list)
    source_file: str = ""
    raw_xml: str = ""

    def has_blocking(self) -> bool:
        """True if at least one unsupported item changes detection."""
        return any(u.severity == BLOCKING for u in self.unsupported)


@dataclass
class ParseResult:
    """Everything that came out of parsing one file or a folder."""

    files: list[Path] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    errors: list[ParseIssue] = field(default_factory=list)
    warnings: list[ParseIssue] = field(default_factory=list)
