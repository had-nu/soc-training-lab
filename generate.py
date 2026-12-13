"""Generate reproducible, entirely fictional SOC telemetry and the offline HTML.

Running this script rewrites ``data/`` and the embedded data/case blocks in
``static/index.html``. Use ``--check`` to verify that they are up to date
without writing anything (suitable for CI).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import random
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).parent
DATA = ROOT / "data"
HTML = ROOT / "static/index.html"

DATA_START = "/*LAB_DATA_START*/"
DATA_END = "/*LAB_DATA_END*/"
CASES_START = "/*LAB_CASES_START*/"
CASES_END = "/*LAB_CASES_END*/"

rng = random.Random(42)
base = datetime(2026, 12, 10, 8, tzinfo=timezone.utc)

schema = {
    "SigninLogs": {
        "TimeGenerated": "datetime",
        "UserPrincipalName": "string",
        "IPAddress": "string",
        "ResultType": "string",
        "AppDisplayName": "string",
        "Location": "string",
        "ConditionalAccessStatus": "string",
        "CorrelationId": "string",
    },
    "SecurityEvent": {
        "TimeGenerated": "datetime",
        "Computer": "string",
        "EventID": "int",
        "Account": "string",
        "IpAddress": "string",
        "Activity": "string",
        "LogonType": "int",
    },
    "EmailEvents": {
        "Timestamp": "datetime",
        "NetworkMessageId": "string",
        "SenderFromAddress": "string",
        "RecipientEmailAddress": "string",
        "Subject": "string",
        "DeliveryAction": "string",
        "DeliveryLocation": "string",
        "ThreatTypes": "string",
    },
    "UrlClickEvents": {
        "Timestamp": "datetime",
        "NetworkMessageId": "string",
        "AccountUpn": "string",
        "Url": "string",
        "ActionType": "string",
        "IsClickedThrough": "bool",
        "IPAddress": "string",
    },
    "DeviceProcessEvents": {
        "Timestamp": "datetime",
        "DeviceName": "string",
        "AccountName": "string",
        "FileName": "string",
        "ProcessCommandLine": "string",
        "InitiatingProcessFileName": "string",
        "SHA256": "string",
    },
    "DeviceNetworkEvents": {
        "Timestamp": "datetime",
        "DeviceName": "string",
        "RemoteIP": "string",
        "RemotePort": "int",
        "RemoteUrl": "string",
        "ActionType": "string",
        "InitiatingProcessFileName": "string",
    },
    "LabAlerts": {
        "TimeGenerated": "datetime",
        "AlertId": "string",
        "Title": "string",
        "Severity": "string",
        "Entity": "string",
        "Source": "string",
    },
    "AssetInventory": {
        "DeviceName": "string",
        "Owner": "string",
        "Criticality": "string",
        "Role": "string",
        "IsolationPolicy": "string",
    },
    "LabChangeLog": {
        "TimeGenerated": "datetime",
        "DeviceName": "string",
        "ChangeId": "string",
        "Description": "string",
        "Approved": "bool",
    },
}

data = {table: [] for table in schema}


def ts(minutes: int) -> str:
    return (base + timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def add(table: str, *values: object) -> None:
    assert len(values) == len(schema[table]), (table, values)
    data[table].append(dict(zip(schema[table], values, strict=True)))


users = ["alice", "bruno", "carla", "david", "eva", "fatima", "goncalo", "helena"]


def upn(user: str) -> str:
    return user + "@marketlab.example"


def h(number: int) -> str:
    return f"{number:064x}"


for n in range(120):
    user = rng.choice(users)
    minute = rng.randrange(0, 480)
    add(
        "SigninLogs",
        ts(minute),
        upn(user),
        "192.0.2." + str(rng.randrange(10, 25)),
        "0" if n % 13 else "50126",
        "Office 365",
        "PT",
        "success" if n % 13 else "notApplied",
        f"base-{n:03}",
    )
for n in range(90):
    user = rng.choice(users)
    minute = rng.randrange(0, 480)
    add(
        "SecurityEvent",
        ts(minute),
        "DC-01",
        4624 if n % 9 else 4625,
        "LAB\\" + user,
        "192.0.2." + str(rng.randrange(10, 25)),
        "Successful logon" if n % 9 else "Failed logon",
        3,
    )
for n in range(48):
    user = rng.choice(users)
    minute = rng.randrange(0, 480)
    add(
        "EmailEvents",
        ts(minute),
        f"normal-{n:03}",
        "news@partner.example",
        upn(user),
        "Daily operations " + str(n),
        "Delivered",
        "Inbox",
        "",
    )
for n in range(80):
    device = rng.choice(["WS-ALICE", "WS-BRUNO", "WS-CARLA", "WS-DAVID", "TRADING-01", "WS-ITOPS"])
    minute = rng.randrange(0, 480)
    filename = rng.choice(["explorer.exe", "msedge.exe", "outlook.exe", "notepad.exe"])
    add(
        "DeviceProcessEvents",
        ts(minute),
        device,
        "user",
        filename,
        filename,
        "explorer.exe",
        h(n + 100),
    )
    add(
        "DeviceNetworkEvents",
        ts(minute + 1),
        device,
        "192.0.2.50",
        443,
        "portal.marketlab.example",
        "ConnectionSuccess",
        filename,
    )

# Case A identity spray: same IP, 3 attempts for 6 different UPNs, then successful sign-in on one.
for j, user in enumerate(users[:6]):
    for attempt in range(3):
        add(
            "SigninLogs",
            ts(60 + j * 2 + attempt),
            upn(user),
            "203.0.113.77",
            "50126",
            "Office 365",
            "ZZ",
            "notApplied",
            f"spray-{user}-{attempt}",
        )
add("SigninLogs", ts(76), upn("carla"), "203.0.113.77", "0", "Office 365", "ZZ", "success", "spray-success")
add("LabAlerts", ts(78), "INC-001", "Multiple failed cloud sign-ins", "Medium", "203.0.113.77", "Sentinel-like")

# Case B phishing, one clicked through, another blocked, third no click, fourth already quarantined
for user, location, action in [
    ("alice", "Inbox", "Delivered"),
    ("bruno", "Inbox", "Delivered"),
    ("carla", "Inbox", "Delivered"),
    ("david", "Quarantine", "Blocked"),
]:
    add(
        "EmailEvents",
        ts(120),
        f"phish-{user}",
        "support@invoice-check.example",
        upn(user),
        "Updated settlement statement",
        action,
        location,
        "Phish",
    )
add(
    "UrlClickEvents",
    ts(126),
    "phish-alice",
    upn("alice"),
    "https://invoice-check.example/review",
    "ClickAllowed",
    True,
    "192.0.2.11",
)
add(
    "UrlClickEvents",
    ts(128),
    "phish-bruno",
    upn("bruno"),
    "https://invoice-check.example/review",
    "ClickBlocked",
    False,
    "192.0.2.12",
)
add("SigninLogs", ts(133), upn("alice"), "198.51.100.91", "0", "Office 365", "ZZ", "success", "phish-followup")
add(
    "LabAlerts",
    ts(125),
    "INC-002",
    "Phishing campaign reported",
    "High",
    "support@invoice-check.example",
    "Defender-like",
)

# Case C workstation suspicious process/network; commands are inert descriptive strings, not payloads
add(
    "DeviceProcessEvents",
    ts(180),
    "WS-BRUNO",
    "bruno",
    "winword.exe",
    "winword.exe statement.docx",
    "outlook.exe",
    h(900),
)
add(
    "DeviceProcessEvents",
    ts(181),
    "WS-BRUNO",
    "bruno",
    "powershell.exe",
    "powershell.exe [synthetic suspicious arguments omitted]",
    "winword.exe",
    h(901),
)
add(
    "DeviceProcessEvents",
    ts(182),
    "WS-BRUNO",
    "bruno",
    "rundll32.exe",
    "rundll32.exe [synthetic arguments omitted]",
    "powershell.exe",
    h(902),
)
add(
    "DeviceNetworkEvents",
    ts(183),
    "WS-BRUNO",
    "198.51.100.44",
    443,
    "update-check.example",
    "ConnectionSuccess",
    "powershell.exe",
)
add("LabAlerts", ts(184), "INC-003", "Suspicious Office child process", "High", "WS-BRUNO", "Defender-like")

# Case D critical system alert - approved service update vs unapproved connection
add(
    "DeviceProcessEvents",
    ts(240),
    "TRADING-01",
    "svc_trading",
    "updater.exe",
    "updater.exe approved update",
    "services.exe",
    h(910),
)
add(
    "DeviceNetworkEvents",
    ts(242),
    "TRADING-01",
    "198.51.100.62",
    443,
    "unknown-connection.example",
    "ConnectionSuccess",
    "updater.exe",
)
add(
    "LabChangeLog",
    ts(235),
    "TRADING-01",
    "CHG-014",
    "Approved updater execution; external destination not listed",
    True,
)
add(
    "LabAlerts",
    ts(244),
    "INC-004",
    "Unexpected outbound connection on critical host",
    "High",
    "TRADING-01",
    "Sentinel-like",
)

# Case E AD / Kerberos; no real attack commands or credentials
for j in range(16):
    add(
        "SecurityEvent",
        ts(300 + j),
        "DC-01",
        4771,
        "LAB\\svc_report",
        "203.0.113.88",
        "Kerberos pre-authentication failed",
        0,
    )
add("SecurityEvent", ts(318), "DC-01", 4768, "LAB\\svc_report", "203.0.113.88", "Kerberos TGT requested", 0)
for j in range(7):
    add(
        "SecurityEvent",
        ts(319 + j),
        "DC-01",
        4769,
        "LAB\\svc_report",
        "203.0.113.88",
        "Kerberos service ticket requested",
        0,
    )
add("SecurityEvent", ts(327), "FILE-01", 4624, "LAB\\svc_report", "203.0.113.88", "Successful network logon", 3)
add(
    "LabAlerts",
    ts(329),
    "INC-005",
    "Unusual service-account authentication",
    "High",
    "LAB\\svc_report",
    "Sentinel-like",
)

# Case F benign approved script, verified known change, no suspicious destination observed
add(
    "DeviceProcessEvents",
    ts(360),
    "WS-ITOPS",
    "itops",
    "powershell.exe",
    "powershell.exe inventory.ps1",
    "taskeng.exe",
    h(920),
)
add(
    "DeviceNetworkEvents",
    ts(361),
    "WS-ITOPS",
    "192.0.2.50",
    443,
    "portal.marketlab.example",
    "ConnectionSuccess",
    "powershell.exe",
)
add("LabChangeLog", ts(355), "WS-ITOPS", "CHG-020", "Approved inventory script; expected hash " + h(920), True)
add("LabAlerts", ts(362), "INC-006", "PowerShell execution detected", "Medium", "WS-ITOPS", "Defender-like")

for device, role, criticality in [
    ("WS-ALICE", "Workstation", "Medium"),
    ("WS-BRUNO", "Workstation", "Medium"),
    ("WS-CARLA", "Workstation", "Medium"),
    ("WS-DAVID", "Workstation", "Medium"),
    ("TRADING-01", "Trading gateway", "Critical"),
    ("WS-ITOPS", "IT maintenance", "High"),
    ("DC-01", "Domain controller", "Critical"),
    ("FILE-01", "File server", "High"),
]:
    add(
        "AssetInventory",
        device,
        "MarketLab IT",
        criticality,
        role,
        "Approval required; coordinate with NOC" if criticality == "Critical" else "Per approved playbook",
    )


def render_csv(table: str, rows: list[dict], *, lowercase_bools: bool, include_header: bool) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=schema[table])
    if include_header:
        writer.writeheader()
    if lowercase_bools:
        writer.writerows(
            {
                key: ("true" if value else "false") if isinstance(value, bool) else value
                for key, value in row.items()
            }
            for row in rows
        )
    else:
        writer.writerows(rows)
    return buffer.getvalue()


def typed_csv(text: str, table: str) -> list[dict]:
    """Restore ints/bools from a rendered CSV so the HTML mirrors the CSV exactly."""
    rows = list(csv.DictReader(io.StringIO(text, newline="")))
    expected = list(schema[table])
    for row in rows:
        if list(row) != expected:
            raise ValueError(f"data/{table}.csv: unexpected header {list(row)}")
    typed = []
    for row in rows:
        restored = {}
        for column, kind in schema[table].items():
            value = row[column]
            if kind == "int":
                restored[column] = int(value)
            elif kind == "bool":
                if value.lower() not in {"true", "false"}:
                    raise ValueError(f"data/{table}.csv: {column} is not a boolean: {value!r}")
                restored[column] = value.lower() == "true"
            else:
                restored[column] = value
        typed.append(restored)
    return typed


def typed_rows(table: str) -> list[dict]:
    """Read the committed human-facing CSV and restore ints/bools from the schema."""
    return typed_csv((DATA / f"{table}.csv").read_text(encoding="utf-8"), table)


def script_json(value: object) -> str:
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    # Prevent an embedded value from terminating the surrounding <script> element.
    return text.replace("</", "<\\/")


def replace_block(text: str, start: str, end: str, body: str) -> str:
    pattern = re.compile(re.escape(start) + r".*?" + re.escape(end), re.DOTALL)
    if not pattern.search(text):
        raise SystemExit(
            f"static/index.html is missing the {start} {end} markers; "
            "restore the generated HTML template before running generate.py."
        )
    replacement = f"{start}\n{body}\n{end}"
    return pattern.sub(lambda _match: replacement, text, count=1)


def build_outputs() -> dict[str, str]:
    outputs: dict[str, str] = {}
    for table, rows in data.items():
        key = next((name for name in ("TimeGenerated", "Timestamp") if name in schema[table]), None)
        if key:
            rows.sort(key=lambda row: row[key])
        outputs[f"data/{table}.csv"] = render_csv(
            table, rows, lowercase_bools=False, include_header=True
        )
        # Headerless copies, with JSON-style booleans, for deterministic Kusto ingestion.
        outputs[f"data/{table}.ingest.csv"] = render_csv(
            table, rows, lowercase_bools=True, include_header=False
        )
    outputs["data/schema.json"] = json.dumps(schema, indent=2)
    outputs["data/counts.json"] = json.dumps({table: len(rows) for table, rows in data.items()}, indent=2)

    html = HTML.read_text(encoding="utf-8")
    embedded_data = {table: typed_csv(outputs[f"data/{table}.csv"], table) for table in schema}
    html = replace_block(
        html,
        DATA_START,
        DATA_END,
        "const data=" + script_json(embedded_data) + ";",
    )
    cases = json.loads((ROOT / "cases.json").read_text(encoding="utf-8"))
    html = replace_block(html, CASES_START, CASES_END, "const cases=" + script_json(cases) + ";")
    outputs["static/index.html"] = html
    return outputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify that generated files are current without writing",
    )
    args = parser.parse_args(argv)
    outputs = build_outputs()
    if args.check:
        stale = []
        for relative, content in outputs.items():
            path = ROOT / relative
            if not path.exists() or path.read_bytes() != content.encode("utf-8"):
                stale.append(relative)
        if stale:
            for relative in stale:
                print(f"out of date: {relative}", file=sys.stderr)
            print("Run 'python3 generate.py' and commit the result.", file=sys.stderr)
            return 1
        print("Generated files are up to date.")
        return 0
    for relative, content in outputs.items():
        path = ROOT / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))
    print({table: len(rows) for table, rows in data.items()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
