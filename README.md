<h1 align="center"><img src="static/icon.png" alt="" width="72"><br>KustoLab</h1>
<p align="center">Security Operations Training</p>

Local-first training environment for security operations, log analysis, incident triage and defensive investigation. All data and scenarios are fictional. All names, logs, network indicators and incident narratives are synthetic. The offline evidence browser, case records and data generation require no proprietary software or cloud service. The optional Kusto integration uses a separately licensed engine only when practising actual KQL. Do not execute recorded command-line text or visit the fictional URLs.

## Start in 30 seconds — no accounts, no Docker

Open `static/index.html` in your browser. The six cases, evidence browser and case-note export work offline. Select a case, inspect its tables, filter individual rows, write a timeline and export a Markdown case record. It is not Sentinel or Defender and the offline browser is not a KQL interpreter.

All records occur in a fixed simulated shift on **2026-12-10, 08:00–16:00 UTC**. The first alert appears at 09:18 UTC. Use explicit dates, rather than `ago()` or portal time-picker defaults. Examples and expected counts assume this exact dataset.

Python 3.10 or later is required only for the optional Kusto client, local web console, data generation and tests.

## Real KQL locally (optional)

Requires Linux x86-64 supporting SSE4.2/AVX2, Docker with Compose, 4 GB available RAM, sufficient free disk space and internet for the first image download (several GB). See [Kusto installation and licence guidance](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-install). The container image is proprietary, separately licensed, not bundled and not required for offline practice. Read and accept the Microsoft terms yourself before setting `ACCEPT_EULA=Y`. The emulator has no authentication; both services bind only to localhost. Do not deploy in production or expose ports.

From the extracted folder:

```bash
# Only after reading and accepting the emulator licence terms:
export ACCEPT_EULA=Y
docker compose up -d
python3 kql.py seed
python3 kql.py check
python3 lab.py
```

Open http://127.0.0.1:8877. Run any tabular KQL query against the real Kusto query engine. Start with `SigninLogs | count` (expected 140). Query results are capped at 500 displayed rows; the count shows returned rows. The seed validates per-table counts, avoids duplicate ingestion, and refuses inconsistent existing tables. It also verifies that the boolean columns contain real booleans rather than nulls or strings. The seed contains no production data or secrets. If port 8080 or 8877 is occupied, see [Configuration](#configuration).

You can also run queries from the terminal:

```bash
printf 'SigninLogs | count\n' | python3 kql.py query
python3 kql.py query my-query.kql
```

To stop, Ctrl+C in the web server, then (the licence variable is still required by Compose):

```bash
ACCEPT_EULA=Y docker compose stop
```

This stops the container without requesting deletion. The data are reproducible; if you deliberately remove the lab container, the emulator-held database may be lost and can be recreated by seeding. Download your case notes separately before leaving the browser. Do not run management commands against real infrastructure.

## Configuration

The defaults work for the documented setup. Change them through the environment or the matching command-line flag; do not edit Python constants.

| Setting | Flag | Default | Used by |
| --- | --- | --- | --- |
| `LAB_PORT` | `--port` | `8877` | `lab.py` web console |
| `KUSTO_URL` | `--base` | `http://127.0.0.1:8080` | `kql.py` client |
| `KUSTO_DB` | `--db` | `SocLab` | `kql.py` client and seed |
| `KUSTO_TIMEOUT` | `--timeout` | `60` seconds | `kql.py` HTTP requests |
| `KUSTO_READY_TIMEOUT` | `--ready-timeout` | `120` seconds | `kql.py` seed/check startup wait |
| `ACCEPT_EULA` | — | unset | Docker Compose licence gate |

Examples:

```bash
LAB_PORT=9000 python3 lab.py
python3 kql.py seed --base http://127.0.0.1:8080 --db SocLab
KUSTO_READY_TIMEOUT=300 python3 kql.py check
```

The optional web console only accepts `Host` and `Origin` headers for the loopback address and port it is bound to. If you change `LAB_PORT`, use the new port in the browser URL. The Kusto container port remains fixed in `compose.yaml`; change that mapping deliberately if 8080 is occupied.

## Data and offline HTML

`data/*.csv`, `data/schema.json`, `data/counts.json` and the embedded data/case blocks in `static/index.html` are generated from `generate.py` and `cases.json`. Do not edit those blocks by hand.

```bash
python3 generate.py          # rewrite the CSV files and static/index.html
python3 generate.py --check  # fail if any generated file is stale (CI)
```

The `.csv` files are the human-readable copies. The headerless `.ingest.csv` copies use lowercase `true`/`false`, the spelling Kusto's CSV ingestion expects, rather than Python-style `True`/`False`. The offline browser loads the data embedded in the HTML, so it keeps working without `data/` or Python. The test suite checks that the HTML, CSV and `cases.json` content agree.

## What to practise

1. Read EXERCISES.md and work through the operators in order (do not open solutions first).
2. Investigate all six incidents using the workspace, KQL and the referenced telemetry.
3. For each case, submit a timeline, entity scope, classification, confidence, authorised containment/escalation, residual uncertainty and handover.
4. Use the assessment rubric to grade your answer. For communication practice, explain the case aloud without reading your notes.
5. The results in solutions/ are separate; use them after attempting each case.

This lab approximates selected vendor-style schema fields for learning; it is not a complete schema or a faithful replica of tenant data, rule logic, access control, correlation or device actions. LabAlerts, LabChangeLog and AssetInventory are custom fictional enrichment tables. Cloud sign-in logs and Windows event logs are separate sources. Defender tables use Timestamp, Sentinel/Azure Monitor examples use TimeGenerated. In a real tenant, verify table availability, licensing, schema and retention.

## External practice for actual consoles

- [TryHackMe Microsoft Sentinel](https://tryhackme.com/module/sentinel): Detect, Investigate, deploy and use actual training interfaces; room access may require subscription or credits.
- [TryHackMe Just Looking](https://tryhackme.com/room/justlooking): Sentinel incidents and analytics rules in a cloud lab. Check access conditions first.
- [SC-200 lab instructions](https://microsoftlearning.github.io/SC-200T00A-Microsoft-Security-Operations-Analyst/): official guided portal labs; some require provisioned licensed tenants.
- [Defender XDR lab module](https://learn.microsoft.com/en-us/training/modules/defend-against-cyberthreats-microsoft-defender-xdr-labs/): real incident and endpoint actions, requires E5/P2 or trials.
- [Defender Office 365 threat remediation](https://learn.microsoft.com/en-us/training/modules/m365-threat-remediate/): mail threat workflows, Safe Links, policies.
- [TryHackMe SOC Level 1](https://tryhackme.com/path/outline/soclevel1): real-world-style logs and investigation scenarios; check availability and costs.
- [Advanced Hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables): verify real table columns.
- [KQL samples gallery](https://learn.microsoft.com/en-us/azure/data-explorer/web-ui-samples-query): alternative cloud KQL datasets if local Docker is unavailable.

## Validation

The dataset and offline web console are independent of cloud services. The included tests cover fixture counts, schema and ingest parity, the simulated shift window, reserved network indicators, case-to-alert consistency, generated HTML parity, malformed HTTP payloads, the 500-row display cap, origin/host checks, and the Kusto client/seed logic against a local fake emulator.

```bash
python3 -m unittest -v test_lab.py
python3 generate.py --check
ruff check .
```

The proprietary Kusto container was executed locally against the committed dataset before this release: `kql.py seed` ingested all nine tables, `kql.py check` verified every count and boolean column, `SigninLogs | count` returned 140, and the failed-sign-in query returned 18 failures across six accounts. The fake-emulator tests remain the automated regression suite; they exercise request construction, readiness, database creation, ingestion and validation without the proprietary image, but they do not replace a real-engine run. Re-run `python3 kql.py seed`, `python3 kql.py check` and the example queries on any new Docker host.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `Cannot listen on 127.0.0.1:8877` | Stop the conflicting service or use `--port` / `LAB_PORT`. |
| `Cannot connect to the Docker daemon` | Start Docker (`sudo systemctl start docker`) and confirm with `docker info`. |
| `Emulator did not become ready within ...` | `docker compose ps`, `docker compose logs kusto`, available RAM, and `ACCEPT_EULA=Y`. |
| Browser reports `Kusto unreachable` or HTTP 503 | The container is down or still starting; run `kql.py check` after it is ready. |
| `count mismatch` during seed/check | Do not keep ingesting into a partial table. Inspect the container, recreate the lab database, then seed again. |
| Browser shows old evidence | Run `python3 generate.py --check`, then `python3 generate.py`, and reload. |
| `Open through python3 lab.py to use Kusto` | The page was opened as a `file://` URL; the offline browser works, but KQL needs the local console. |

## Licence

This project is licensed under the GNU Affero General Public License v3.0. See `LICENSE`.
