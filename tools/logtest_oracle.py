"""DEV-ONLY oracle: ask a real Wazuh 4.x manager (lab VM) whether a pattern matches a string.

Not part of the installed package. Needs: ssh access to the lab VM with passwordless sudo.

How one experiment runs (all inside ONE ssh call, see REMOTE_SCRIPT):
  1. Write a rules file with exactly ONE test rule (id in 199000-199999) to RULES_FILE,
     same owner, group and mode as local_rules.xml.
  2. Open a NEW wazuh-logtest session. Each session loads the ruleset from disk, so the
     running manager (wazuh-analysisd) never loads our rule and is never restarted.
  3. Send each test string with rules_debug on, then close the session.
  4. finally: delete RULES_FILE (the local side also deletes it again over a second ssh call).

Why the default rules cannot decide the result:
  - Only one custom rule exists per session, and it has only the condition under test.
  - We read logtest's rule trace ("Trying rule: N", "*Rule N matched"). Verdict:
      "match"        our rule id is in the output
      "no match"     the trace shows our rule was tried and it is not in the output
      "inconclusive" our rule was never tried (a default rule took the event first),
                     the ruleset failed to load, or Wazuh did not see the exact string.
    So a default rule can only ever make a result "inconclusive", never a wrong yes/no.
  - We check that Wazuh saw the exact text: full_log must equal the string we sent.

We talk to the same logtest Unix socket that /var/ossec/bin/wazuh-logtest uses, with JSON in
and out, instead of parsing the interactive tool's text output.
"""

import base64
import json
import subprocess
from dataclasses import dataclass, field

SSH = ["ssh", "-p", "2222", "-o", "BatchMode=yes", "roy@127.0.0.1"]
PYTHON = "/var/ossec/framework/python/bin/python3"  # ships with every 4.x manager
RULES_FILE = "/var/ossec/etc/rules/wm_oracle_rules.xml"
FIRST_ID, LAST_ID = 199000, 199999
MATCH, NO_MATCH, INCONCLUSIVE = "match", "no match", "inconclusive"


@dataclass
class Experiment:
    """One test rule and the strings to send through it.

    tag: match / regex use the raw log line; field / action use a JSON event {name: string}.
    pattern_type None means "write no type= attribute" (to test a tag's default).
    """

    name: str
    tag: str
    pattern_type: str | None
    pattern: str
    strings: list[str]
    negate: bool = False
    field_name: str = "wm"
    event_field: str | None = None  # JSON key to put the string in (default: field_name)
    results: dict[str, str] = field(default_factory=dict)
    load_errors: list[str] = field(default_factory=list)


def rule_xml(exp: Experiment, rule_id: int) -> str:
    """The rules file for one experiment. The pattern is written raw: Wazuh decodes no entities."""
    attrs = (f' type="{exp.pattern_type}"' if exp.pattern_type else "") + (
        ' negate="yes"' if exp.negate else "")
    name = f' name="{exp.field_name}"' if exp.tag == "field" else ""
    return (f'<group name="wm_oracle,">\n  <rule id="{rule_id}" level="3">\n'
            f"    <{exp.tag}{name}{attrs}>{exp.pattern}</{exp.tag}>\n"
            f"    <description>wm_oracle {exp.name}</description>\n  </rule>\n</group>\n")


def event_for(exp: Experiment, text: str) -> tuple[str, str]:
    """(event, log_format) carrying `text` so that the tested tag sees exactly `text`."""
    if exp.tag in ("match", "regex"):
        return text, "syslog"  # no syslog header, so the whole line is the log
    return json.dumps({exp.event_field or (exp.field_name if exp.tag == "field" else exp.tag): text}), "json"


def verdict(rule_id: int, sent: str, reply: dict) -> str:
    """Turn one logtest reply into MATCH / NO_MATCH / INCONCLUSIVE (see module docstring)."""
    if reply.get("error") or reply.get("full_log") != sent:
        return INCONCLUSIVE
    if str(reply.get("rule_id")) == str(rule_id):
        return MATCH
    tried = any(line.startswith(f"Trying rule: {rule_id} ") for line in reply.get("rules_debug") or [])
    return NO_MATCH if tried else INCONCLUSIVE


REMOTE_SCRIPT = r'''
import json, os, socket, struct, sys
RULES, SOCK = sys.argv[1], "/var/ossec/queue/sockets/logtest"
REF = "/var/ossec/etc/rules/local_rules.xml"

def recv(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk: raise RuntimeError("logtest socket closed")
        buf += chunk
    return buf

def call(command, params):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    data = json.dumps({"version": 1, "origin": {"name": "wm_oracle", "module": "wm_oracle"},
                       "command": command, "parameters": params}).encode()
    s.sendall(struct.pack("<I", len(data)) + data)
    reply = json.loads(recv(s, struct.unpack("<I", recv(s, 4))[0]))
    s.close()
    return reply

def run(batch):
    with open(RULES, "w") as f:
        f.write(batch["xml"])
    st = os.stat(REF)
    os.chown(RULES, st.st_uid, st.st_gid)
    os.chmod(RULES, st.st_mode & 0o777)
    token, out = None, []
    try:
        for event, fmt in batch["events"]:
            params = {"event": event, "log_format": fmt, "location": "wm_oracle",
                      "options": {"rules_debug": True}}
            if token:
                params["token"] = token
            r = call("log_processing", params)
            d = r.get("data") or {}
            token = d.get("token", token)
            o = d.get("output") or {}
            out.append({"error": r.get("error") or (d.get("codemsg", 0) < 0), "messages": d.get("messages") or r.get("message"),
                        "rule_id": (o.get("rule") or {}).get("id"), "full_log": o.get("full_log"),
                        "rules_debug": d.get("rules_debug")})
    finally:
        if token:
            call("remove_session", {"token": token})
    return out

try:
    print(json.dumps([run(b) for b in json.load(sys.stdin)]))
finally:
    if os.path.exists(RULES):
        os.remove(RULES)
'''


def _ssh(command: str, stdin: str = "", timeout: int = 1800) -> str:
    """Run one command in the VM and return stdout. Raises on a non-zero exit."""
    done = subprocess.run(SSH + [command], input=stdin, capture_output=True, text=True,
                          timeout=timeout, encoding="utf-8")
    if done.returncode:
        raise RuntimeError(f"ssh {command[:60]!r} failed ({done.returncode}): {done.stderr.strip()}")
    return done.stdout


def manager_started_at() -> str:
    """When wazuh-manager last started; used to notice a restart while our file existed."""
    return _ssh("systemctl show -p ActiveEnterTimestamp wazuh-manager").strip()


def run_experiments(experiments: list[Experiment]) -> None:
    """Run every experiment in the VM and fill in exp.results / exp.load_errors.

    Always removes RULES_FILE. If the manager restarted during the run (so it may have loaded a
    test rule), it is restarted again after cleanup.
    """
    if len(experiments) > LAST_ID - FIRST_ID + 1:
        raise ValueError("too many experiments for the reserved id range")
    batches = []
    for n, exp in enumerate(experiments):
        events = [event_for(exp, s) for s in exp.strings]
        batches.append({"xml": rule_xml(exp, FIRST_ID + n), "events": events})
    script = base64.b64encode(REMOTE_SCRIPT.encode()).decode()
    before = manager_started_at()
    try:
        out = _ssh(f"sudo {PYTHON} -c \"import base64;exec(base64.b64decode('{script}'))\" "
                   f"{RULES_FILE}", stdin=json.dumps(batches))
    finally:
        _ssh(f"sudo rm -f {RULES_FILE}")
        if manager_started_at() != before:
            _ssh("sudo systemctl restart wazuh-manager", timeout=300)
    for n, (exp, replies) in enumerate(zip(experiments, json.loads(out))):
        for text, (event, _), reply in zip(exp.strings, batches[n]["events"], replies):
            exp.results[text] = verdict(FIRST_ID + n, event, reply)
            if reply.get("error"):
                exp.load_errors.append(str(reply.get("messages")))
