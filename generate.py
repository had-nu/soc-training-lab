"""Generate reproducible, entirely fictional SOC telemetry. No external requests."""
from pathlib import Path
import csv, json, random
from datetime import datetime, timedelta, timezone
ROOT=Path(__file__).parent
rng=random.Random(42)
base=datetime(2026,12,10,8,tzinfo=timezone.utc)
def ts(m): return (base+timedelta(minutes=m)).isoformat().replace('+00:00','Z')
schema={
 'SigninLogs':{'TimeGenerated':'datetime','UserPrincipalName':'string','IPAddress':'string','ResultType':'string','AppDisplayName':'string','Location':'string','ConditionalAccessStatus':'string','CorrelationId':'string'},
 'SecurityEvent':{'TimeGenerated':'datetime','Computer':'string','EventID':'int','Account':'string','IpAddress':'string','Activity':'string','LogonType':'int'},
 'EmailEvents':{'Timestamp':'datetime','NetworkMessageId':'string','SenderFromAddress':'string','RecipientEmailAddress':'string','Subject':'string','DeliveryAction':'string','DeliveryLocation':'string','ThreatTypes':'string'},
 'UrlClickEvents':{'Timestamp':'datetime','NetworkMessageId':'string','AccountUpn':'string','Url':'string','ActionType':'string','IsClickedThrough':'bool','IPAddress':'string'},
 'DeviceProcessEvents':{'Timestamp':'datetime','DeviceName':'string','AccountName':'string','FileName':'string','ProcessCommandLine':'string','InitiatingProcessFileName':'string','SHA256':'string'},
 'DeviceNetworkEvents':{'Timestamp':'datetime','DeviceName':'string','RemoteIP':'string','RemotePort':'int','RemoteUrl':'string','ActionType':'string','InitiatingProcessFileName':'string'},
 'LabAlerts':{'TimeGenerated':'datetime','AlertId':'string','Title':'string','Severity':'string','Entity':'string','Source':'string'},
 'AssetInventory':{'DeviceName':'string','Owner':'string','Criticality':'string','Role':'string','IsolationPolicy':'string'},
 'LabChangeLog':{'TimeGenerated':'datetime','DeviceName':'string','ChangeId':'string','Description':'string','Approved':'bool'}
}
data={k:[] for k in schema}
def add(t,*v):
 assert len(v)==len(schema[t]),(t,v)
 data[t].append(dict(zip(schema[t],v)))
users=['alice','bruno','carla','david','eva','fatima','goncalo','helena']
def upn(u):return u+'@marketlab.example'
def h(n):return f'{n:064x}'
for n in range(120):
 u=rng.choice(users);m=rng.randrange(0,480)
 add('SigninLogs',ts(m),upn(u),'192.0.2.'+str(rng.randrange(10,25)),'0' if n%13 else '50126','Office 365','PT','success' if n%13 else 'notApplied',f'base-{n:03}')
for n in range(90):
 u=rng.choice(users);m=rng.randrange(0,480)
 add('SecurityEvent',ts(m),'DC-01',4624 if n%9 else 4625,'LAB\\'+u,'192.0.2.'+str(rng.randrange(10,25)),'Successful logon' if n%9 else 'Failed logon',3)
for n in range(48):
 u=rng.choice(users);m=rng.randrange(0,480)
 add('EmailEvents',ts(m),f'normal-{n:03}','news@partner.example',upn(u),'Daily operations '+str(n),'Delivered','Inbox','')
for n in range(80):
 d=rng.choice(['WS-ALICE','WS-BRUNO','WS-CARLA','WS-DAVID','TRADING-01','WS-ITOPS']);m=rng.randrange(0,480)
 f=rng.choice(['explorer.exe','msedge.exe','outlook.exe','notepad.exe'])
 add('DeviceProcessEvents',ts(m),d,'user',f,f,'explorer.exe',h(n+100))
 add('DeviceNetworkEvents',ts(m+1),d,'192.0.2.50',443,'portal.marketlab.example','ConnectionSuccess',f)
# Case A identity spray: same IP, 3 attempts for 6 different UPNs, then successful sign-in on one.
for j,u in enumerate(users[:6]):
 for attempt in range(3):
  add('SigninLogs',ts(60+j*2+attempt),upn(u),'203.0.113.77','50126','Office 365','ZZ','notApplied',f'spray-{u}-{attempt}')
add('SigninLogs',ts(76),upn('carla'),'203.0.113.77','0','Office 365','ZZ','success','spray-success')
add('LabAlerts',ts(78),'INC-001','Multiple failed cloud sign-ins','Medium','203.0.113.77','Sentinel-like')
# Case B phishing, one clicked through, another blocked, third no click, fourth already quarantined
for u,loc,act in [('alice','Inbox','Delivered'),('bruno','Inbox','Delivered'),('carla','Inbox','Delivered'),('david','Quarantine','Blocked')]:
 add('EmailEvents',ts(120),f'phish-{u}','support@invoice-check.example',upn(u),'Updated settlement statement',act,loc,'Phish')
add('UrlClickEvents',ts(126),'phish-alice',upn('alice'),'https://invoice-check.example/review','ClickAllowed',True,'192.0.2.11')
add('UrlClickEvents',ts(128),'phish-bruno',upn('bruno'),'https://invoice-check.example/review','ClickBlocked',False,'192.0.2.12')
add('SigninLogs',ts(133),upn('alice'),'198.51.100.91','0','Office 365','ZZ','success','phish-followup')
add('LabAlerts',ts(125),'INC-002','Phishing campaign reported','High','support@invoice-check.example','Defender-like')
# Case C workstation suspicious process/network; commands are inert descriptive strings, not payloads
add('DeviceProcessEvents',ts(180),'WS-BRUNO','bruno','winword.exe','winword.exe statement.docx','outlook.exe',h(900))
add('DeviceProcessEvents',ts(181),'WS-BRUNO','bruno','powershell.exe','powershell.exe [synthetic suspicious arguments omitted]','winword.exe',h(901))
add('DeviceProcessEvents',ts(182),'WS-BRUNO','bruno','rundll32.exe','rundll32.exe [synthetic arguments omitted]','powershell.exe',h(902))
add('DeviceNetworkEvents',ts(183),'WS-BRUNO','198.51.100.44',443,'update-check.example','ConnectionSuccess','powershell.exe')
add('LabAlerts',ts(184),'INC-003','Suspicious Office child process','High','WS-BRUNO','Defender-like')
# Case D critical system alert - approved service update vs unapproved connection
add('DeviceProcessEvents',ts(240),'TRADING-01','svc_trading','updater.exe','updater.exe approved update','services.exe',h(910))
add('DeviceNetworkEvents',ts(242),'TRADING-01','198.51.100.62',443,'unknown-connection.example','ConnectionSuccess','updater.exe')
add('LabChangeLog',ts(235),'TRADING-01','CHG-014','Approved updater execution; external destination not listed',True)
add('LabAlerts',ts(244),'INC-004','Unexpected outbound connection on critical host','High','TRADING-01','Sentinel-like')
# Case E AD / Kerberos; no real attack commands or credentials
for j in range(16):
 add('SecurityEvent',ts(300+j),'DC-01',4771,'LAB\\svc_report','203.0.113.88','Kerberos pre-authentication failed',0)
add('SecurityEvent',ts(318),'DC-01',4768,'LAB\\svc_report','203.0.113.88','Kerberos TGT requested',0)
for j in range(7):
 add('SecurityEvent',ts(319+j),'DC-01',4769,'LAB\\svc_report','203.0.113.88','Kerberos service ticket requested',0)
add('SecurityEvent',ts(327),'FILE-01',4624,'LAB\\svc_report','203.0.113.88','Successful network logon',3)
add('LabAlerts',ts(329),'INC-005','Unusual service-account authentication','High','LAB\\svc_report','Sentinel-like')
# Case F benign approved script, verified known change, no suspicious destination observed
add('DeviceProcessEvents',ts(360),'WS-ITOPS','itops','powershell.exe','powershell.exe inventory.ps1','taskeng.exe',h(920))
add('DeviceNetworkEvents',ts(361),'WS-ITOPS','192.0.2.50',443,'portal.marketlab.example','ConnectionSuccess','powershell.exe')
add('LabChangeLog',ts(355),'WS-ITOPS','CHG-020','Approved inventory script; expected hash '+h(920),True)
add('LabAlerts',ts(362),'INC-006','PowerShell execution detected','Medium','WS-ITOPS','Defender-like')
for d,role,crit in [('WS-ALICE','Workstation','Medium'),('WS-BRUNO','Workstation','Medium'),('WS-CARLA','Workstation','Medium'),('WS-DAVID','Workstation','Medium'),('TRADING-01','Trading gateway','Critical'),('WS-ITOPS','IT maintenance','High'),('DC-01','Domain controller','Critical'),('FILE-01','File server','High')]:
 add('AssetInventory',d,'MarketLab IT',crit,role,'Approval required; coordinate with NOC' if crit=='Critical' else 'Per approved playbook')
for name,rows in data.items():
 key='TimeGenerated' if 'TimeGenerated' in schema[name] else 'Timestamp' if 'Timestamp' in schema[name] else None
 if key:rows.sort(key=lambda x:x[key])
 with (ROOT/'data'/f'{name}.csv').open('w',newline='',encoding='utf-8') as f:
  w=csv.DictWriter(f,fieldnames=schema[name]);w.writeheader();w.writerows(rows)
 # Headerless copies specifically for deterministic Kusto ingestion
 with (ROOT/'data'/f'{name}.ingest.csv').open('w',newline='',encoding='utf-8') as f:
  w=csv.DictWriter(f,fieldnames=schema[name]);w.writerows(rows)
(ROOT/'data/schema.json').write_text(json.dumps(schema,indent=2))
(ROOT/'data/counts.json').write_text(json.dumps({k:len(v) for k,v in data.items()},indent=2))
print({k:len(v) for k,v in data.items()})
