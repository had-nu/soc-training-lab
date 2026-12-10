import csv,json,unittest,threading,urllib.request,urllib.error
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).parent
import lab
def rows(t):
 with (ROOT/'data'/f'{t}.csv').open() as f:return list(csv.DictReader(f))
class Fixtures(unittest.TestCase):
 def test_counts(self):
  counts=json.loads((ROOT/'data/counts.json').read_text())
  for t,n in counts.items():
   self.assertEqual(len(rows(t)),n)
   with (ROOT/'data'/f'{t}.ingest.csv').open() as f:self.assertEqual(len(list(csv.reader(f))),n)
 def test_spray(self):
  a=[r for r in rows('SigninLogs') if r['IPAddress']=='203.0.113.77']
  fail=[r for r in a if r['ResultType']!='0']
  self.assertEqual((len(fail),len({r['UserPrincipalName'] for r in fail})),(18,6))
  self.assertEqual([r['UserPrincipalName'] for r in a if r['ResultType']=='0'],['carla@marketlab.example'])
 def test_phish(self):
  r=[r for r in rows('EmailEvents') if r['ThreatTypes']=='Phish']
  self.assertEqual(len(r),4)
  self.assertEqual(sum(r['DeliveryAction']=='Delivered' for r in r),3)
  self.assertEqual(len(rows('UrlClickEvents')),2)
 def test_kerberos(self):
  from collections import Counter
  self.assertEqual(Counter(r['EventID'] for r in rows('SecurityEvent') if r['IpAddress']=='203.0.113.88'),{'4771':16,'4768':1,'4769':7,'4624':1})
 def test_approved(self):
  p=[r for r in rows('DeviceProcessEvents') if r['DeviceName']=='WS-ITOPS' and r['FileName']=='powershell.exe'][0]
  r=[r for r in rows('LabChangeLog') if r['DeviceName']=='WS-ITOPS'][0]
  self.assertIn(p['SHA256'],r['Description'])
class Web(unittest.TestCase):
 def test_local_console(self):
  srv=lab.ThreadingHTTPServer(('127.0.0.1',0),lab.Handler)
  old=lab.PORT;lab.PORT=srv.server_port
  thread=threading.Thread(target=srv.serve_forever,daemon=True);thread.start()
  base=f'http://127.0.0.1:{lab.PORT}'
  try:
   with urllib.request.urlopen(base) as r:self.assertIn(b'MarketLab',r.read())
   with patch('kql.query',return_value={'columns':['Count'],'rows':[[140]]}):
    req=urllib.request.Request(base+'/query',b'{"query":"SigninLogs | count"}',{'Content-Type':'application/json','Origin':base})
    with urllib.request.urlopen(req) as r:self.assertEqual(json.load(r)['rows'],[[140]])
   req=urllib.request.Request(base+'/query',b'{"query":"SigninLogs | count"}',{'Content-Type':'application/json','Origin':'https://example.com'})
   with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(req)
   self.assertEqual(e.exception.code,403)
  finally:srv.shutdown();srv.server_close();thread.join();lab.PORT=old
if __name__=='__main__':unittest.main()
