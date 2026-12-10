# Reference solutions — spoilers
These queries use real KQL syntax and the provided synthetic schema. Expected facts were computed from CSVs; queries require Kusto to execute. The queries are examples, not the only correct answers.

## KQL exercises

1. 
```kql
SigninLogs | count
```
Expected 140.

2.
```kql
SigninLogs | project TimeGenerated, UserPrincipalName, ResultType | take 5
```

3.
```kql
SigninLogs
| where TimeGenerated between (datetime(2026-12-10T09:00:00Z) .. datetime(2026-12-10T09:20:00Z))
| where ResultType != "0"
```

4. Add `| sort by TimeGenerated asc | take 10`.

5.
```kql
SigninLogs
| where ResultType != "0"
| summarize Failures=count() by IPAddress
| sort by Failures desc
```
203.0.113.77 should be top, with 18 failures.

6.
```kql
SigninLogs
| where ResultType != "0"
| summarize by IPAddress, UserPrincipalName
| summarize DistinctUsers=count() by IPAddress
| sort by DistinctUsers desc
```
The spray IP targeted six distinct users.

7.
```kql
SigninLogs
| summarize Failed=countif(ResultType != "0"), Success=countif(ResultType == "0") by IPAddress
| sort by Failed desc
```

8.
```kql
SigninLogs
| where IPAddress == "203.0.113.77"
| summarize Events=count() by bin(TimeGenerated, 5m), ResultType
| sort by TimeGenerated asc
```

9.
```kql
SigninLogs | where UserPrincipalName =~ "alice@marketlab.example"
```

10.
```kql
EmailEvents
| where SenderFromAddress == "support@invoice-check.example"
| join kind=leftouter (UrlClickEvents | project NetworkMessageId, ClickTime=Timestamp, ActionType, IsClickedThrough) on NetworkMessageId
| project RecipientEmailAddress, DeliveryAction, DeliveryLocation, ClickTime, ActionType, IsClickedThrough
```
Four messages: three delivered, one blocked; one click allowed, one blocked, two without click events. Missing clicks are unknown, not necessarily false.

11.
```kql
DeviceProcessEvents
| where DeviceName == "WS-BRUNO"
| where Timestamp between (datetime(2026-12-10T11:00:00Z) .. datetime(2026-12-10T11:05:00Z))
| join kind=leftouter (AssetInventory | project DeviceName, Criticality) on DeviceName
| project Timestamp, DeviceName, FileName, InitiatingProcessFileName, Criticality
| sort by Timestamp asc
```

12.
```kql
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| join kind=leftouter (LabChangeLog | project DeviceName, ChangeId, Description, Approved) on DeviceName
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, SHA256, ChangeId, Description, Approved
```
A matching device alone is not sufficient to validate a change. Check time, owner, hash and execution context.

## Case reference observations

### INC-001
18 failed logins from 203.0.113.77, six UPNs, then successful authentication for carla at 09:16 UTC from that address. No proof of credential theft, MFA bypass or post-authentication access. Candidate T1110.003 (password spraying). Verify risk/auth details, device, sessions, baseline, subsequent activity. Escalate as suspected identity compromise, revoke sessions or reset credentials only as authorised; coordinate user validation.

### INC-002
Four targeted recipients; alice, bruno and carla delivered; david blocked. Alice clicked through 10:06, bruno blocked 10:08; no observed clicks for carla or david. Alice has unusual sign-in from 198.51.100.91 at 10:13. Correlation is suspicious, not proof she entered credentials. Check Safe Links, post-delivery actions, user reports, mailbox rules, Entra sign-in/session evidence. Scope and quarantine/removal per authority, preserve headers, consider identity containment. Candidate T1566.002 if link-based phishing supported.

### INC-003
11:00 Office spawned from Outlook; 11:01 PowerShell from Word; 11:02 rundll32 from PowerShell; 11:03 connection from PowerShell to 198.51.100.44:443. Suspicious chain and network traffic. Verify lineage with process IDs in a real tenant, signature, reputation and device timeline; no conclusive C2 or payload verdict here. Per playbook, consider device isolation with approval, preserve timeline and escalate. Candidate T1059.001 based on PowerShell, not necessarily confirmed malicious execution.

### INC-004
TRADING-01 critical trading gateway; 11:55 approved updater execution, 12:00 updater process, 12:02 unexpected connection to 198.51.100.62:443. Change does not account for destination. Inconclusive, high urgency due to asset impact; validate update signature, change owner, expected vendor endpoint, proxy/DNS logs, NOC observations. Convene incident lead and NOC, propose approved least-disruptive containment. Do not assume approval for isolation. Escalate urgently if indicators strengthen.

### INC-005
203.0.113.88 / LAB\\svc_report: 16 events 4771 at 13:00–13:15; one 4768 at 13:18; seven 4769 at 13:19–13:25; 4624 on FILE-01 at 13:27 (network logon, type 3).
```kql
SecurityEvent
| where IpAddress == "203.0.113.88"
| summarize Events=count() by EventID, Computer
| sort by EventID asc
```
```kql
SecurityEvent
| where IpAddress == "203.0.113.88"
| project TimeGenerated, Computer, EventID, Account, Activity, LogonType
| sort by TimeGenerated asc
```
Possible credential misuse, not proof of Kerberoasting or compromise from ticket requests alone. Investigate failure codes, SPNs, service-account baseline, host/process activity, change records, identity telemetry. Escalate and coordinate service account actions due to dependency risks.

### INC-006
14:00 approved inventory PowerShell script on WS-ITOPS; 14:01 expected network destination portal.marketlab.example; CHG-020 at 13:55 records expected hash (matches). Likely benign positive within evidence limits. Validate approval/time window/account, verify script signature and scope, ensure no secondary indicators. Tune narrowly by signed/known hash, constrained expected host/account, reviewed expiry; retain detections for other contexts. Case is not proof all future executions are benign.
