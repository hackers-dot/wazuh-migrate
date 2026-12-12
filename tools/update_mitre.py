"""Build src/siem_rules_upgrade/data/mitre_attack.json from MITRE's official ATT&CK STIX data.

Usage (run by a maintainer, never by the converter; the converter only reads the small JSON):
    python tools/update_mitre.py                 # download the latest Enterprise ATT&CK bundle
    python tools/update_mitre.py bundle.json     # or use a bundle you already downloaded

Only MITRE's public data is downloaded; no rule content is sent anywhere.

License (https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt): MITRE grants
a royalty-free license to use ATT&CK for research, development and commercial purposes, and
"Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright
designation and this license in any such copy". So the JSON carries both texts.
"""

import json
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

BUNDLE_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
LICENSE_URL = "https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt"
OUT = Path(__file__).resolve().parent.parent / "src" / "siem_rules_upgrade" / "data" / "mitre_attack.json"
LICENSE = ("The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to "
           "use ATT&CK® for research, development, and commercial purposes. Any copy you make for "
           "such purposes is authorized provided that you reproduce MITRE's copyright designation "
           "and this license in any such copy.")


def attack_id(obj: dict) -> str | None:
    """The ATT&CK id (T1110, TA0006 ...) from an object's mitre-attack external reference."""
    return next((r["external_id"] for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def active(obj: dict) -> bool:
    """False for revoked or deprecated objects (they are left out, so they stay a todo)."""
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def build(bundle: dict) -> dict:
    """The small lookup: version, attribution, tactics and techniques (sub-techniques with parent)."""
    objects = [o for o in bundle["objects"] if active(o)]
    collection = next(o for o in bundle["objects"] if o["type"] == "x-mitre-collection")
    tactics = {o["x_mitre_shortname"]: (attack_id(o), o["name"])
               for o in objects if o["type"] == "x-mitre-tactic"}
    techniques = {}
    for o in objects:
        tid = attack_id(o) if o["type"] == "attack-pattern" else None
        if not tid:
            continue
        phases = [p["phase_name"] for p in o.get("kill_chain_phases", [])
                  if p.get("kill_chain_name") == "mitre-attack" and p["phase_name"] in tactics]
        entry = {"name": o["name"], "tactics": sorted({tactics[p][0] for p in phases})}
        if "." in tid:
            entry["parent"] = tid.split(".")[0]
        techniques[tid] = entry
    version = collection["x_mitre_version"]
    year = datetime.fromisoformat(collection["modified"].replace("Z", "+00:00")).year
    return {
        "attack_version": version,
        "domain": collection["name"],
        "modified": collection["modified"],
        "source": BUNDLE_URL,
        "attribution": f"© {year} The MITRE Corporation. This work is reproduced and distributed "
                       "with the permission of The MITRE Corporation.",
        "license": LICENSE,
        "license_source": LICENSE_URL,
        "tactics": dict(sorted((tid, name) for tid, name in tactics.values())),
        "techniques": dict(sorted(techniques.items())),
    }


def main(argv: list[str]) -> None:
    """Read the bundle (file argument, or download) and write OUT."""
    if argv:
        text = Path(argv[0]).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(BUNDLE_URL, timeout=120) as response:
            text = response.read().decode("utf-8")
    data = build(json.loads(text))
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"ATT&CK {data['attack_version']}: {len(data['tactics'])} tactics, "
          f"{len(data['techniques'])} techniques -> {OUT}")


if __name__ == "__main__":
    main(sys.argv[1:])
