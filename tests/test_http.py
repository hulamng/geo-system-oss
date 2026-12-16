import json
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from geo_core import Core
from server import GEOHTTPServer

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.core=Core(self.tmp.name)
        self.server=GEOHTTPServer(('127.0.0.1',0),self.core)
        self.thread=threading.Thread(target=lambda:self.server.serve_forever(poll_interval=0.02),daemon=True);self.thread.start()
        self.base='http://127.0.0.1:'+str(self.server.server_port)
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.core.close();self.tmp.cleanup()
    def request(self,path,method='GET',payload=None,headers=None,raw=None):
        headers={'Content-Type':'application/json',**(headers or {})}
        body=raw if raw is not None else (json.dumps(payload or {}).encode() if method!='GET' else None)
        req=Request(self.base+path,data=body,method=method,headers=headers)
        try:
            response=urlopen(req,timeout=3)
        except HTTPError as e: response=e
        with response:
            return response.status, response.read(), dict(response.headers)
    def test_state_and_health(self):
        code,body,headers=self.request('/api/state')
        self.assertEqual(code,200);self.assertTrue(json.loads(body)['data']['csrf_token'])
        self.assertEqual(headers['X-Content-Type-Options'],'nosniff')
        self.assertNotIn('Access-Control-Allow-Origin',headers)
        self.assertEqual(self.request('/api/health')[0],200)
    def test_csrf_required(self):
        code,body,_=self.request('/api/questions','POST',{'text':'x'})
        self.assertEqual(code,403);self.assertEqual(json.loads(body)['error']['code'],'csrf_failed')
        code,_,_=self.request('/api/questions','POST',{'text':'x'},headers={'X-GEO-CSRF':self.core.csrf_token,'Origin':self.base})
        self.assertEqual(code,200)
    def test_cross_origin_even_with_token_denied(self):
        code,_,_=self.request('/api/questions','POST',{'text':'x'},headers={'X-GEO-CSRF':self.core.csrf_token,'Origin':'https://evil.example'})
        self.assertEqual(code,403)
    def test_rebinding_host_denied_on_reads(self):
        code,_,_=self.request('/api/state',headers={'Host':'evil.example'})
        self.assertEqual(code,403)
    def test_json_scalar_and_nan_rejected(self):
        for body in (b'[]',b'{"weight":NaN}',b'{"weight":1e309}',b'{'):
            code,_,_=self.request('/api/questions','POST',headers={'X-GEO-CSRF':self.core.csrf_token},raw=body)
            self.assertEqual(code,400)
    def test_export_and_csv_template(self):
        code,body,headers=self.request('/api/export')
        self.assertEqual(code,200);self.assertEqual(json.loads(body)['schema_version'],1)
        self.assertIn('attachment',headers['Content-Disposition'])
        self.assertEqual(self.request('/api/templates/facts.csv')[0],200)
    def test_path_traversal_blocked(self):
        code,_,_=self.request('/%2e%2e/geo_core.py')
        self.assertEqual(code,403)
    def test_read_post_method_not_confused(self):
        code,body,_=self.request('/api/state','POST',headers={'X-GEO-CSRF':self.core.csrf_token})
        self.assertIn(code,(400,404));self.assertFalse(json.loads(body)['ok'])
    def test_lead_and_source_extract_routes(self):
        headers={'X-GEO-CSRF':self.core.csrf_token}
        self.assertEqual(self.request('/api/leads','POST',{'organization':'客户'},headers)[0],200)
        _,body,_=self.request('/api/sources','POST',{'title':'资料','content':'候选资料段落'},headers)
        source=json.loads(body)['data']
        code,body,_=self.request('/api/sources/'+source['id']+'/extract','POST',{},headers)
        self.assertEqual(code,200);self.assertEqual(json.loads(body)['data']['created'],1)
    def test_explicit_preview_origin_allows_only_its_exact_host_port(self):
        self.server.allowed_origin='http://127.0.0.1:4173'
        headers={'Host':'127.0.0.1:4173','Origin':'http://127.0.0.1:4173'}
        self.assertEqual(self.request('/api/state',headers=headers)[0],200)
        self.assertEqual(self.request('/api/state',headers={'Host':'127.0.0.1:4174'})[0],403)
        headers['Origin']='http://127.0.0.1:4174'
        self.assertEqual(self.request('/api/state',headers=headers)[0],403)
    def test_overflow_number_in_import_does_not_corrupt_state(self):
        self.core.update_workspace({'company':'原公司'})
        payload=self.core.export();payload['entities']['audit'][0]['details']['huge']=1.0
        raw=json.dumps({'data':payload}).replace('"huge": 1.0','"huge": 1e309').encode()
        code,_,_=self.request('/api/import','POST',headers={'X-GEO-CSRF':self.core.csrf_token},raw=raw)
        self.assertEqual(code,400)
        code,body,_=self.request('/api/state')
        self.assertEqual(code,200);self.assertEqual(json.loads(body)['data']['workspace']['company'],'原公司')

if __name__=='__main__': unittest.main()
