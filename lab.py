"""Loopback-only lab web console. Data browser works without the Kusto emulator."""
import json
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import kql
ROOT=Path(__file__).parent
PORT=8877
class Handler(BaseHTTPRequestHandler):
 def send(self,data,typ,status=200):
  self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(data)));self.send_header('X-Content-Type-Options','nosniff');self.send_header('Cache-Control','no-store');self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'");self.end_headers();self.wfile.write(data)
 def permitted(self):
  return self.headers.get('Host') in [f'localhost:{PORT}',f'127.0.0.1:{PORT}']
 def do_GET(self):
  if not self.permitted():return self.send(b'Localhost only','text/plain',403)
  if self.path=='/':return self.send((ROOT/'static/index.html').read_bytes(),'text/html; charset=utf-8')
  return self.send(b'Not found','text/plain',404)
 def do_POST(self):
  if not self.permitted() or self.headers.get('Origin') not in [f'http://localhost:{PORT}',f'http://127.0.0.1:{PORT}']:return self.send(b'Forbidden','text/plain',403)
  if self.path!='/query':return self.send(b'Not found','text/plain',404)
  try:
   if self.headers.get('Content-Type','').split(';')[0]!='application/json':raise ValueError('JSON required')
   length=int(self.headers.get('Content-Length',0))
   if not 0<length<=16000:raise ValueError('Query size limit')
   obj=json.loads(self.rfile.read(length));csl=obj['query']
   if not isinstance(csl,str):raise ValueError('Expected query string')
   result=kql.query(csl)
   result['total']=len(result['rows']);result['rows']=result['rows'][:500]
   self.send(json.dumps(result,ensure_ascii=False).encode(),'application/json')
  except (OSError,ValueError,RuntimeError,KeyError) as e:
   self.send(json.dumps({'error':str(e)}).encode(),'application/json',400)
if __name__=='__main__':
 print(f'SOC Lab: http://127.0.0.1:{PORT}/')
 try:ThreadingHTTPServer(('127.0.0.1',PORT),Handler).serve_forever()
 except KeyboardInterrupt:pass
