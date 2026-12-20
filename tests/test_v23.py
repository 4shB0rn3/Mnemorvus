"""Offline public-report discovery tests using invented excerpts. No provider requests."""
import os
import socket
from pathlib import Path
import tempfile
import json
import httpx
from unittest import TestCase
from unittest.mock import patch
from contextlib import ExitStack

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import server, archive as ar, config, sources as src, public_reader as reader, ranking, discovery, evidence
try:
    import test_v21
except ImportError:
    from . import test_v21

URLS=[
    'https://bleepingcomputer.com/news/security/foxconn-confirms-security-breach-after-hackers-demand-15-million',
    'https://www.govinfosecurity.com/maersk-probes-ransomware-claim-tied-to-legacy-system-a-33362',
    'https://www.watchguard.com/wgrd-security-hub/ransomware-tracker/whitearmor',
    'https://www.ic3.gov/CSA/2026/260526.pdf',
    'https://blog.checkpoint.com/security/how-luna-moth-runs-data-extortion-like-a-business/',
    'https://unit42.paloaltonetworks.com/luna-moth-callback-phishing/'
]
NEW='https://newsecuritypublisher.org/research/fictional-cedar'
TOPIC='Cedar Glass'
NEWS='https://www.bitdefender.com/en-us/blog/businessinsights/monthly-brief'
def html(title,body):
    return ('<article><h1>'+title+'</h1><p>'+body+'</p></article>').encode()
def result(title,url,desc='A sample account of threat actor research'):
    return dict(title=title,url=url,description=desc)

class DiscoveryTests(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        stack=ExitStack()
        self.addCleanup(stack.close)
        self.hits=[];self.pages={};self.searches=[]
        stack.enter_context(patch.dict(os.environ,BRAVE_SEARCH_API_KEY='offline-key',OTX_API_KEY='',AI_PROVIDER='kimi',KIMI_API_KEY='offline-model'))
        stack.enter_context(patch.object(src,'fetch',side_effect=self.offline))
        stack.enter_context(patch.object(discovery.time,'sleep'))
        self.unknown=stack.enter_context(patch.object(reader,'read',side_effect=lambda u:self.pages[u]))
        self.model=stack.enter_context(patch.object(ranking,'fetch',side_effect=self.kimi))
        # Extraction has its own request path. Keep it offline and empty here.
        import extract
        stack.enter_context(patch.object(extract,'fetch',return_value=dict(choices=[dict(message=dict(content='[]'))])))
        stack.enter_context(patch.object(extract.time,'sleep'))
        for fn in ('malpedia','live_posts','posts','bibliography','feed','discover'):
            stack.enter_context(patch.object(src,fn,return_value=[]))
    def offline(self,url,**kw):
        if 'api.search.brave.com' in url:
            self.searches.append(kw['params']['q'])
            if isinstance(self.hits,Exception):raise self.hits
            return {'web':{'results':self.hits}}
        return self.pages[url]
    def kimi(self,url,**kw):
        prompt=json.loads(kw['json']['messages'][1]['content'])
        if 'choices' in prompt:
            result=['Dated activity']
        else:
            k=next(iter(prompt['sources']))
            quote=prompt['sources'][k]['excerpt'][:60]
            result=[dict(text='The publication describes a fictional test case.',citations=[dict(id=k,quote=quote)])]
        return dict(choices=[dict(message=dict(content=json.dumps(result)))])
    def investigate(self,q,mode='quick',ai=False):
        self.assertTrue(server.lock.acquire(blocking=False))
        server.work(q,mode,(),ai)
        p=server.profile(q)
        self.assertIn('discovery',p,server.status()['results'])
        self.assertNotIn('offline-key',str(p));self.assertNotIn('offline-model',str(p))
        return p
    def test_supported_links(self):
        for url in URLS:self.assertTrue(src.approved(url),url)
        self.assertTrue(src.canonical(URLS[0]).startswith('https://www.bleepingcomputer.com/'))
        self.assertFalse(src.approved(NEW))
    def test_luna_pdf_and_expansion(self):
        self.hits=[result('Luna Moth advisory',URLS[3]),result('Luna Moth research',URLS[5])]
        with patch.object(test_v21,'TOPIC','Luna Moth'):
            self.pages[URLS[3]]=test_v21.pdf().replace(b'Mock Finch was observed on October 10, 2025.',b'Luna Moth is also known as Cobalt Finch.'.ljust(44))
        self.pages[URLS[5]]=html('Luna Moth','Luna Moth is a fictional test fixture here, using content generated for the offline unit tests.')
        p=self.investigate('Luna Moth')
        self.assertTrue(any('Cobalt Finch' in q for q in self.searches),str(p['discovery']['pages']))
        self.assertTrue(p['name_links'][0]['expand'])
        self.assertEqual(p['coverage']['Official advisories'],1)
        self.assertEqual(p['profile_status'],'Research profile')
        self.assertEqual(len(self.searches),3)
        self.assertEqual(self.model.call_count,0)
        self.assertEqual(self.investigate('Luna Moth')['discovery']['stats']['cached'],2)
    def test_roundup_and_ai(self):
        self.hits=[result('Monthly research',NEWS,'White Armor research update')]
        self.pages[NEWS]=html('Monthly research','Other subjects are receiving very different coverage today.</p><h2>WhiteArmor</h2><p>A fictional example of reporting for this month, with claims subject to review.</p><h2>Another group</h2><p>Another group and unrelated subject are mentioned elsewhere in the report.</p><h3>IOCs</h3><p>'+'a'*64)
        p=self.investigate('WhiteArmor','standard',True)
        self.assertEqual(p['profile_status'],'Preliminary profile')
        self.assertEqual(p['iocs'],[])
        self.assertTrue(p['docs'][0]['section_only'])
        self.assertNotIn('Another group',p['docs'][0]['summary'])
        self.assertEqual(p['discovery']['priorities'],['Dated activity'])
        self.assertTrue(p['ai'][0]['support'])
        snapshot=server.investigation(server.status()['history_id'])
        for key in ('discovery','ai','provider','timeline','docs','edges','iocs','checks','history','coverage'):
            self.assertEqual(snapshot[key],p[key])
        with ar.connect() as db:
            db.execute("DELETE FROM state WHERE k LIKE 'research23-%'")
        self.assertEqual(server.investigation(server.status()['history_id'])['ai'],p['ai'])
        self.assertEqual(self.model.call_count,2)
        self.assertEqual(len(self.searches),6)
    def test_new_publisher(self):
        self.hits=[result(TOPIC,NEW),result(TOPIC,NEW+'?tracking=y'),result('Cedar Glass cyberattack','http://localhost/blog/private')]
        self.pages[NEW]=html(TOPIC+' campaign',('Cedar Glass also known as Frost Peak is a fictional example in a threat actor research article. '*4)+'</p><h2>IOCs</h2><p>'+'b'*64)
        p=self.investigate(TOPIC,'deep')
        self.unknown.assert_called_once_with(NEW)
        self.assertEqual(p['docs'][0]['tier'],'New publisher · review')
        self.assertEqual(p['profile_status'],'Unverified topic')
        self.assertEqual(p['coverage']['Source groups'],0)
        self.assertEqual(p['name_links'],[])
        self.assertEqual(p['iocs'],[])
        self.assertEqual(len(self.searches),12)
    def test_wrong_article(self):
        self.hits=[result(TOPIC,NEW)]
        self.pages[NEW]=html('Garden notes','This exhibit features entirely unrelated gardening instructions. '*7)
        p=self.investigate(TOPIC)
        self.assertEqual(p['docs'],[])
        self.assertEqual(p['discovery']['stats']['rejected'],1)
    def test_quota(self):
        req=httpx.Request('GET','https://api.search.brave.com/')
        self.hits=httpx.HTTPStatusError('no',request=req,response=httpx.Response(429,request=req))
        p=self.investigate(TOPIC)
        self.assertEqual(len(self.searches),1)
        self.assertIn('quota',p['discovery']['queries'][0]['status'])
        self.assertTrue(src.feed.called)
    def test_no_key(self):
        with patch.dict(os.environ,BRAVE_SEARCH_API_KEY=''):
            p=self.investigate(TOPIC)
            self.assertEqual(self.searches,[])
            self.assertEqual(p['discovery']['providers'][0]['status'],'Key missing')
            self.assertTrue(src.discover.called)
    def test_upgrade_names(self):
        article=src.parse_publication(URLS[4],html('Cedar Glass report','Cedar Glass is also known as "Paper Finch" according to this made up regression test.'),'Check Point Research')
        with ar.connect() as db:
            ar.persist(db,[article])
            article.pop('name_links')
            db.execute('UPDATE docs SET payload=? WHERE id=?',(json.dumps(article),article['id']))
            db.execute("DELETE FROM state WHERE k='names-v23'")
        ar.setup()
        p=ar.profile(TOPIC)
        self.assertEqual(p['name_links'][0]['name'],'Paper Finch')
        self.assertFalse(p['name_links'][0]['expand'])
        self.assertEqual(p['docs'][0]['id'],article['id'])
    def test_publisher_refusal(self):
        self.hits=[result('Luna Moth research',URLS[5])]
        self.pages[URLS[5]]=b'<h1>Access denied</h1>'
        # 2.6: a denial page is looked up once in the Internet Archive (simulated: not archived).
        with patch.object(src,'wayback_get',return_value=(404,{},b'')) as archive:
            p=self.investigate('Luna Moth')
        self.assertEqual(archive.call_count,1)
        self.assertEqual(p['profile_status'],'Unverified topic')
        self.assertEqual(p['discovery']['pages'][0]['status'],'Access denied · no archived copy')
        self.assertEqual(p['coverage']['Public research'],0)
        self.assertEqual(p['docs'][0]['category'],'Headline')
    def test_public_reader(self):
        for url in ['https://local.onion/research/unsafe','https://127.0.0.1/blog/unsafe','https://user@news.org/blog/unsafe','https://news.org/research/package.zip','https://news.org/research/../x','https://news.org:8080/blog/unsafe','https://news.org/login/unsafe']:
            self.assertFalse(reader.candidate(url),url)
        with patch.object(socket,'getaddrinfo',return_value=[(socket.AF_INET,1,0,'',('127.0.0.1',443))]):
            with self.assertRaises(ValueError):reader.addresses('news.org')
        with patch.object(reader,'PublicConnection') as conn:
            response=conn.return_value.getresponse.return_value.__enter__.return_value
            response.status=302
            response.getheader.return_value='https://other.org/blog/unsafe-news'
            with self.assertRaisesRegex(ValueError,'Off-site redirect'):REAL_READ(NEW)
            self.assertEqual(conn.call_count,1)
REAL_READ=reader.read
