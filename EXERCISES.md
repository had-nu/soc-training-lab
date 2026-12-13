# MarketLab — training workbook

## Ground rules
Do not use the solution file until after making an attempt. Do not look up the synthetic IPs/domains in third-party tools. In a real incident, document how you would validate reputation and context. Frozen time: 2026-12-10 UTC, 08:00–16:00. No live telemetry. No actual containment actions.

## Stage 1 — KQL fundamentals (45–90 min)
1. Count all rows in SigninLogs. Compare with the ingestion manifest in `data/counts.json`.
2. Return five sign-in entries with only TimeGenerated, UserPrincipalName and ResultType.
3. Filter failed authentications in the 09:00–09:20 UTC window.
4. Sort failed authentications chronologically and return the first ten.
5. Group failed authentications by IP, count them, and sort descending.
6. Count distinct target accounts by IP for failed sign-ins. Use exact distinct counting in this small dataset.
7. Compute failed and successful login counts per IP with countif().
8. Group the suspicious IP's sign-ins in 5-minute time bins.
9. Find sign-in records for account alice, case-insensitively.
10. Join the email delivery log and the click events on NetworkMessageId. Preserve emails with no recorded click.
11. Project a concise endpoint timeline; enrich device name with asset criticality.
12. Compare a broad PowerShell detection against the approved change records; explain why process name alone is too broad.

## Stage 2 — six investigations (30–45 min each)
Work through case descriptions in the HTML console. For every case, submit:
- Alert title, UTC window and initial hypothesis;
- Queries and observations;
- Timeline and affected entities;
- Classification: true positive, benign positive, false positive or inconclusive, with rationale;
- Priority/severity and confidence (separate);
- Proposed response, approval boundary and escalation;
- Handover including unresolved evidence and next owner;
- ATT&CK candidate technique(s), if justified, not automatic attribution.

### Case 1 — suspicious cloud identity
Assess whether password spray is plausible, whether any sign-in succeeded, and what cannot be inferred. Distinguish auth success from confirmed adversary access. What would you check in real Entra ID?

### Case 2 — phishing
Determine delivery scope, clicked-through versus blocked versus no evidence of clicks, and suspect subsequent login. Decide what to do with messages and identities under a playbook. A clicked link is not proof of credential submission.

### Case 3 — endpoint
Explain process chain and connection timing; distinguish network association from proven C2. Determine how to preserve evidence and contain under policy. Name Defender portal surfaces you would use.

### Case 4 — critical market infrastructure
Evaluate change ticket and unexpected destination. Do not automatically isolate a trading gateway. Coordinate with NOC and security incident commander; make a reasoned escalation, taking business continuity and the risk of delay into account.

### Case 5 — Windows/Kerberos
Explain Event IDs 4771, 4768, 4769, 4624, 4625; count events by ID and reconstruct the service-account timeline. Differentiate password failures, ticket requests and logon. Avoid unsupported attack attribution.

### Case 6 — detection tuning
Check approved script hash, execution context and known network destination. A benign positive still merits explanation. Propose a narrowly scoped exception with expiry/review and detection coverage retained.

## Stage 3 — scenario assessment (60–75 min)
- 5 min: SOC L1 responsibilities and investigative scope.
- 10 min: Sentinel vs Defender XDR, alert vs incident, workbook vs playbook, analytics rules.
- 15 min: KQL live tasks 3, 5, 7, 10 (no solution notes).
- 20 min: randomly select two cases and explain the investigation in English.
- 10 min: prioritise simultaneous phishing, workstation and trading gateway alerts. Justify severity and actions.
- 5 min: produce a brief shift handover or verbal swarm-call update.

## Scoring rubric (100 points per case)
| Dimension | Points |
|---|---:|
| Alert validation and initial hypothesis | 10 |
| Relevant telemetry and correct KQL | 25 |
| Timeline, scope and correlation | 20 |
| Classification, confidence and uncertainty | 15 |
| Response, authorisation and escalation | 20 |
| Documentation and concise communication | 10 |

No points for unsupported conclusions, invented evidence or acting outside authorisation. Partial credit for a clear, defensible approach even if syntax needs correction.

## Suggested schedule
Day 1: stage 1 + Sentinel concepts.
Day 2: cases 1 and 2, identity and phishing.
Day 3: case 3 and Defender XDR guided module.
Day 4: case 5, Kerberos and Windows event logs.
Day 5: cases 4 and 6, coordination and tuning.
Day 6: revisit weak cases and do an external Sentinel lab if available.
Day 7: stage 3 scenario assessment.
