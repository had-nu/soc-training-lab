# MarketLab — SOC training environment

Local-first training environment for security operations, log analysis, incident triage and defensive investigation. All data and scenarios are fictional. All names, logs, network indicators and incident narratives are synthetic. The offline evidence browser, case records and data generation require no proprietary software or cloud service. The optional Kusto integration uses a separately licensed engine only when practising actual KQL. Do not execute recorded command-line text or visit the fictional URLs.

## Start in 30 seconds — no accounts, no Docker

Open `static/index.html` in your browser. The six cases, evidence browser and case-note export work offline. Select a case, inspect its tables, filter individual rows, write a timeline and export a Markdown case record. It is not Sentinel or Defender and the offline browser is not a KQL interpreter.

All records occur in a fixed simulated shift on **2026-12-10, 08:00–16:00 UTC**. The first alert appears at 09:18 UTC. Use explicit dates, rather than `ago()` or portal time-picker defaults. Examples and expected counts assume this exact dataset.

## Real KQL locally (optional)

Requires Linux x86-64 supporting SSE4.2/AVX2, Docker with Compose, 4 GB available RAM, sufficient free disk space and internet for the first image download (several GB). See [Kusto installation and licence guidance](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-install). The container image is proprietary, separately licensed, not bundled and not required for offline practice. Read and accept the Microsoft terms yourself before setting ACCEPT_EULA=Y. The emulator has no authentication; both services bind only to localhost. Do not deploy in production or expose ports.

From the extracted folder:

```bash
# Only after reading and accepting the the emulator licence terms:
ACCEPT_EULA=Y docker compose up -d
python3 kql.py seed
python3 kql.py check
python3 lab.py
```

Open http://127.0.0.1:8877. Run any tabular KQL query against the real Kusto query engine. Start with `SigninLogs | count` (expected 140). Query results are capped at 500 displayed rows; the count shows returned rows. The seed validates per-table counts, avoids duplicate ingestion, and refuses inconsistent existing tables. The seed contains no production data or secrets. If port 8080 or 8877 is occupied, stop the conflicting local service or change the corresponding lab configuration deliberately.

You can also run queries from the terminal:

```bash
printf 'SigninLogs | count\n' | python3 kql.py query
python3 kql.py query my-query.kql
```

To stop, Ctrl+C in the web server, then `ACCEPT_EULA=Y docker compose stop`.
This stops the container without requesting deletion. The data are reproducible; if you deliberately remove the lab container, the emulator-held database may be lost and can be recreated by seeding. Download your case notes separately before leaving the browser. Do not run management commands against real infrastructure.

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

The dataset and offline web console are independent of cloud services. The included Python tests verify fixture counts, case relationships, and the local HTTP console including a mocked Kusto response. The actual container was not executed in the authoring environment (Docker not installed); use the seed/check commands to verify it on your machine. The included solution queries were reviewed against the synthetic schema and expected results, not executed on a real Kusto server here.

```bash
python3 -m unittest -v test_lab.py
```
