"""Plain data classes that hold a parsed Wazuh 4.x rule."""

from dataclasses import dataclass, field


@dataclass
class Condition:
    """One matching condition inside a rule, e.g. <match>, <srcip> or <field name="...">."""

    kind: str
    name: str | None
    value: str
    attributes: dict[str, str] = field(default_factory=dict)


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
    unsupported: list[str] = field(default_factory=list)
    source_file: str = ""
    raw_xml: str = ""
