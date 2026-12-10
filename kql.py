"""Local Kusto emulator client and idempotent dataset loader (Python standard library)."""
import argparse,json,sys,time,urllib.request,urllib.error
from pathlib import Path
ROOT=Path(__file__).parent
BASE='http://127.0.0.1:8080'
DB='SocLab'
SCHEMA=json.loads((ROOT/'data/schema.json').read_text())
COUNTS=json.loads((ROOT/'data/counts.json').read_text())
def request(csl,db=DB,mgmt=False):
 payload={'csl':csl}
 if db:payload['db']=db
 req=urllib.request.Request(BASE+('/v1/rest/mgmt' if mgmt else '/v1/rest/query'),json.dumps(payload).encode(),{'Content-Type':'application/json','Accept':'application/json'})
 try:
  with urllib.request.urlopen(req,timeout=60) as res:ret=json.load(res)
 except urllib.error.HTTPError as e:raise RuntimeError('Kusto HTTP '+str(e.code)+': '+e.read().decode(errors='replace')[:2000]) from e
 if 'error' in ret:raise RuntimeError(str(ret['error']))
 if ret.get('Exceptions'):raise RuntimeError(str(ret['Exceptions']))
 tables=ret.get('Tables',[])
 if not tables:raise RuntimeError('No tables returned by engine')
 return tables
def query(csl):
 if not csl.strip() or csl.lstrip().startswith('.'):raise ValueError('Enter a tabular KQL query, not a management command.')
 tables=request(csl)
 t=tables[0]
 return {'columns':[x['ColumnName'] for x in t['Columns']],'rows':t['Rows']}
def mgmt(csl,db=DB):return request(csl,db,True)
def ready():
 for _ in range(60):
  try:mgmt('.show cluster',None);return
  except (OSError,RuntimeError):time.sleep(2)
 raise RuntimeError('Emulator did not become ready; inspect docker compose logs.')
def seed():
 ready()
 dbs=mgmt('.show databases',None)[0]
 names={str(row[0]).lower() for row in dbs['Rows']}
 if DB.lower() not in names:
  mgmt('.create database SocLab persist (@" /kustodata/dbs/SocLab/md", @" /kustodata/dbs/SocLab/data")'.replace('@" ','@"'),None)
 for table,cols in SCHEMA.items():
  mgmt('.create-merge table '+table+'('+', '.join(k+':'+v for k,v in cols.items())+')')
  current=query(table+' | count')['rows'][0][0]
  expected=COUNTS[table]
  if current==0:
   mgmt(f'.ingest into table {table}(@" /labdata/{table}.ingest.csv")'.replace('@" ','@"'))
   for _ in range(20):
    current=query(table+' | count')['rows'][0][0]
    if current>=expected:break
    time.sleep(1)
  if current!=expected:raise RuntimeError(f'{table}: got {current}, expected {expected}. No further ingestion; inspect the lab container before resetting.')
  print(f'{table}: {current}/{expected}')
 print('Dataset verified.')
def main():
 p=argparse.ArgumentParser()
 p.add_argument('action',choices=['seed','query','check'])
 p.add_argument('file',nargs='?')
 a=p.parse_args()
 try:
  if a.action=='seed':seed()
  elif a.action=='check':
   for t,n in COUNTS.items():
    actual=query(t+' | count')['rows'][0][0]
    print(t,actual,'expected',n)
    if actual!=n:raise RuntimeError('Count mismatch')
  else:
   out=query(Path(a.file).read_text() if a.file else sys.stdin.read())
   print(json.dumps(out,indent=2,ensure_ascii=False))
 except (OSError,ValueError,RuntimeError) as e:
  print(str(e),file=sys.stderr);sys.exit(1)
if __name__=='__main__':main()
