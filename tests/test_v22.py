"""Isolated Brave Search fixtures. No credentials, paid requests or live traffic."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import tempfile
import os
import json
import httpx

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
from fastapi.testclient import TestClient
import server, archive as ar, config, sources as src

TOPIC='Paper Finch'
URL='https://blog.talosintelligence.com/paper-finch-campaign/'
KEY='fictional-key-do-not-display'
def fixtures(url,**kw):
    if url=='https://api.search.brave.com/res/v1/web/search':
        return {'web':{'results':[
            dict(title='Paper Finch report',url=URL+'?tracking=1',description='<b>Paper Finch</b> research'),
            dict(title='Paper Finch report',url=URL),
            dict(title='Paper Finch report',url='https://blog.talosintelligence.com.fake.invalid/report/'),
            dict(title='Other research',url='https://blog.talosintelligence.com/other/'),
            dict(title='Paper Finch',url='http://127.0.0.1/'),
            dict(title='Paper Finch',url='https://blog.talosintelligence.com/file.exe'),
            dict(title='Paper Finches',url='https://blog.talosintelligence.com/finches/')
        ]}}
    if url==URL:return b'<article><h1>Paper Finch report</h1><p>Paper Finch is a fictional name used in this offline discovery test.</p></article>'
    raise ValueError('No network')

class BraveTests(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token}
    def run_work(self,mode):
        self.assertTrue(server.lock.acquire(blocking=False))
        server.work(TOPIC,mode)
        return server.status()['results'][0]
    def test_brave_mode(self):
        with patch.dict(os.environ,BRAVE_SEARCH_API_KEY=KEY),patch.object(src,'fetch',side_effect=fixtures) as mock:
            result=self.run_work('brave')
            self.assertEqual(mock.call_count,2)
            self.assertEqual(mock.call_args_list[0].kwargs['headers']['X-Subscription-Token'],KEY)
            self.assertNotIn(KEY,str(mock.call_args_list[1]))
            self.assertIn('"Paper Finch"',mock.call_args_list[0].kwargs['params']['q'])
            self.assertEqual(result['count'],1)
            self.assertEqual(result['matches'][0]['url'],URL)
            self.assertTrue(ar.profile(TOPIC)['docs'][0]['full'])
            self.assertTrue(ar.profile(TOPIC)['docs'][0]['via_brave'])
            self.assertEqual(self.run_work('brave')['added'],0)
            self.assertEqual(mock.call_count,3)
            self.assertTrue(ar.profile(TOPIC)['docs'][0]['full'])
            self.assertEqual(len(ar.profile(TOPIC)['docs']),1)
    def test_discover_once(self):
        with patch.dict(os.environ,BRAVE_SEARCH_API_KEY=KEY),patch.object(src,'fetch',side_effect=fixtures) as mock:
            self.assertEqual(self.run_work('discover')['status'],'OK')
            self.assertEqual(sum('api.search.brave.com' in c.args[0] for c in mock.call_args_list),1)
            self.assertTrue(ar.profile(TOPIC)['docs'][0]['via_brave'])
    def test_key_absent(self):
        with patch.dict(os.environ,BRAVE_SEARCH_API_KEY=' '),patch.object(src,'fetch',side_effect=ValueError()) as mock:
            res=self.client.post('/api/collect',headers=self.headers,json=dict(mode='brave',q=TOPIC))
            self.assertEqual(res.status_code,400)
            self.run_work('discover')
            self.assertFalse(any('api.search.brave.com' in c.args[0] for c in mock.call_args_list))
    def test_key_redaction(self):
        with patch.dict(os.environ,BRAVE_SEARCH_API_KEY=KEY,OTX_API_KEY=KEY,KIMI_API_KEY=KEY),patch.object(src,'fetch',side_effect=fixtures):
            self.run_work('brave')
            data=server.overview()
            self.assertTrue(data['brave'])
            self.assertTrue(data['key_status']['OTX_API_KEY'])
            self.assertNotIn(KEY,json.dumps(data))
            self.assertNotIn(KEY,json.dumps(ar.profile(TOPIC)))
    def test_provider_errors(self):
        for code,expected in [(401,'Check API key'),(403,'Access denied'),(429,'Rate limit or quota reached')]:
            req=httpx.Request('GET','https://api.search.brave.com/')
            error=httpx.HTTPStatusError(KEY,request=req,response=httpx.Response(code,request=req))
            with patch.dict(os.environ,BRAVE_SEARCH_API_KEY=KEY),patch.object(src,'fetch',side_effect=error):
                result=self.run_work('brave')
                self.assertEqual(result['status'],expected)
                self.assertNotIn(KEY,str(result))
    def test_empty_results(self):
        with patch.dict(os.environ,BRAVE_SEARCH_API_KEY=KEY),patch.object(src,'fetch',return_value={'web':{'results':[]}}):
            self.assertEqual(self.run_work('brave')['status'],'No eligible matches')
        self.assertFalse(ar.profile(TOPIC)['docs'])
