"""2.6: pages the publisher refused, read from the Internet Archive; saved-page import; related-post teasers.
Disposable SQLite databases. Every host is simulated by patching the request functions. No network."""
import io
import json
import os
import re
import tempfile
from contextlib import ExitStack
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import httpx
from fastapi.testclient import TestClient
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, DecodedStreamObject

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, discovery, server, sources as src, public_reader, evidence, ranking, extract

PAGES=Path('/home/claude/pagecheck')
def page(name):return (PAGES/name).read_bytes()

CISA='https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a'
CISA_PDF='https://www.cisa.gov/sites/default/files/2023-11/aa23-320a_scattered_spider.pdf'
CISA_FEED='https://www.cisa.gov/cybersecurity-advisories/all.xml'
CYBLE='https://cyble.com/threat-actor-profiles/scattered-spider/'
MSFT='https://www.microsoft.com/en-us/security/blog/2023/10/25/octo-tempest-crosses-boundaries-to-facilitate-extortion-encryption-and-destruction/'
DFIR='https://thedfirreport.com/2025/08/05/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-2/'
NEW='https://threatresearch-sample.org/research/scattered-spider-profile'
WB='https://web.archive.org/web/'
STAMP={CISA:'20261215221311',CYBLE:'20260317025832',CISA_PDF:'20261215193922',CISA_FEED:'20261214101500',NEW:'20261201080000'}
HTML={'content-type':'text/html; charset=UTF-8','location':''}
OFFLINE=page('microsoft_blog__archive.html')

def refusal(url,code=403):
    req=httpx.Request('GET',url)
    return httpx.HTTPStatusError('refused',request=req,response=httpx.Response(code,request=req))

def pdf(text):
    writer=PdfWriter()
    writer.add_metadata({'/Title':'Scattered Spider advisory'})
    p=writer.add_blank_page(660,780)
    font=DictionaryObject({NameObject('/Type'):NameObject('/Font'),NameObject('/Subtype'):NameObject('/Type1'),NameObject('/BaseFont'):NameObject('/Helvetica')})
    p[NameObject('/Resources')]=DictionaryObject({NameObject('/Font'):DictionaryObject({NameObject('/F1'):font})})
    contents=DecodedStreamObject()
    contents.set_data(('BT /F1 10 Tf 20 650 Td ('+text+') Tj ET').encode())
    p[NameObject('/Contents')]=writer._add_object(contents)
    out=io.BytesIO();writer.write(out)
    return out.getvalue()

class Archive:
    """Simulated web.archive.org. `copies` maps an original URL to (body, headers). `plan` holds forced statuses per URL."""
    def __init__(self):
        self.copies={};self.plan={};self.calls=[]
    def __call__(self,target,cap):
        self.calls.append(target)
        u=httpx.URL(target)
        assert u.scheme=='https' and u.host=='web.archive.org',target
        m=re.fullmatch(r'/web/(\w+?)id_/(.+)',target.split('web.archive.org',1)[1])
        stamp,original=m.groups()
        steps=self.plan.get(original)
        if steps:
            step=steps.pop(0) if len(steps)>1 else steps[0]
            if step=='timeout':raise httpx.ReadTimeout('slow')
            if isinstance(step,tuple):return step
            if step!=200:return step,HTML,OFFLINE if step==503 else b''
        if original not in self.copies:return 404,HTML,b''
        if stamp=='2':return 302,dict(HTML,location='/web/'+STAMP.get(original,'20261210000000')+'id_/'+original),b''
        body,head=self.copies[original]
        return 200,head,body

class Base(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.archive=Archive()
        self.wb=self.stack.enter_context(patch.object(src,'wayback_get',side_effect=self.archive))
        self.sleep=self.stack.enter_context(patch.object(src.time,'sleep'))
        self.site={}
        self.net=self.stack.enter_context(patch.object(src,'fetch',side_effect=self.direct))
        self.archive.copies[CISA]=(page('cisa_advisory__archive.html'),HTML)
        self.archive.copies[CYBLE]=(page('cyble_profile__archive.html'),HTML)
    def direct(self,url,**kw):
        out=self.site.get(url,refusal(url))
        if isinstance(out,Exception):raise out
        return out
    def stored(self,url):
        return next(d for d in ar.corpus() if d['url']==url)

class ArchiveTests(Base):
    def test_refused_page_read_from_archive(self):
        d=src.article(CISA)
        self.assertEqual((d['url'],d['source'],d['archived']),(CISA,'CISA','2026-12-15'))
        self.assertFalse(d.get('unreviewed'))
        self.assertTrue(d['full'])
        self.assertTrue(any('Scattered Spider threat actors' in t for t in d['passages']))
        self.assertGreater(len(d['passages']),50)
        self.assertTrue(d['references'])
        self.assertFalse([r for r in d['references'] if 'archive.org' in r])
        self.assertFalse([t for t in d['passages'] if 'web.archive.org' in t or 'Wayback Machine' in t])
        self.assertEqual(self.archive.calls,[WB+'2id_/'+CISA,WB+STAMP[CISA]+'id_/'+CISA])
        # The field survives storage and the profile.
        with ar.connect() as db:ar.persist(db,[d])
        self.assertEqual(self.stored(CISA)['archived'],'2026-12-15')
        p=ar.profile('Scattered Spider')
        self.assertEqual(next(x for x in p['docs'] if x['url']==CISA)['archived'],'2026-12-15')

    def test_challenge_page_tries_archive(self):
        self.site[CYBLE]=page('cyble_profile__app.html')     # 200 with a Cloudflare challenge body
        d=src.article(CYBLE)
        self.assertEqual((d['url'],d['archived']),(CYBLE,'2026-03-17'))
        self.assertTrue(any('Scattered Spider' in t for t in d['passages']))
        # The real site answers 403 with the same body.
        with ar.connect() as db:db.execute('DELETE FROM state')
        self.site[CYBLE]=refusal(CYBLE)
        self.assertEqual(src.article(CYBLE)['archived'],'2026-03-17')

    def test_no_article_page_skips_archive(self):
        self.site[CISA]=b'<html><head><title>Advisory</title></head><body><div>Short.</div></body></html>'
        with self.assertRaises(ValueError) as e:src.article(CISA)
        self.assertEqual(str(e.exception),'No article text')
        self.site[CISA]=refusal(CISA,404)
        self.assertRaises(httpx.HTTPStatusError,src.article,CISA)
        self.site[CISA]=refusal(CISA,500)
        self.assertRaises(httpx.HTTPStatusError,src.article,CISA)
        self.wb.assert_not_called()

    def test_normal_site_unchanged(self):
        self.site[MSFT]=page('microsoft_blog__app.html')
        d=src.article(MSFT)
        self.assertNotIn('archived',d)
        self.wb.assert_not_called()
        self.assertEqual(self.net.call_count,1)

    def test_retries_then_success(self):
        steps=[503,503]
        real=self.archive.__call__
        def flaky(target,cap):
            if steps:
                self.archive.calls.append(target)
                return steps.pop(0),HTML,OFFLINE
            return real(target,cap)
        self.wb.side_effect=flaky
        d=src.article(CISA)
        self.assertEqual(d['archived'],'2026-12-15')
        self.assertEqual(len(self.archive.calls),4)        # 503, 503, 302, 200
        self.assertEqual(self.sleep.call_count,2)

    def test_archive_unavailable(self):
        self.archive.plan[CISA]=[503]
        with self.assertRaises(src.NoArchive) as e:src.article(CISA)
        self.assertEqual(discovery.why(e.exception),'Access denied · no archived copy')
        self.assertEqual(server.reason(e.exception),'HTTP 403 · no archived copy')
        self.assertEqual(len(self.archive.calls),3)
        # Remembered for a day: the next run does not ask again.
        self.assertRaises(src.NoArchive,src.article,CISA)
        self.assertEqual(len(self.archive.calls),3)
        key=src._miss_key(CISA)
        with ar.connect() as db:
            db.execute('UPDATE state SET v=? WHERE k=?',(json.dumps(dict(url=CISA,at=(datetime.now(timezone.utc)-timedelta(hours=25)).isoformat())),key))
        self.archive.plan.clear()
        self.assertEqual(src.article(CISA)['archived'],'2026-12-15')
        # Timeouts are retried the same way.
        self.archive.plan[CYBLE]=['timeout']
        self.site[CYBLE]=refusal(CYBLE)
        self.assertRaises(src.NoArchive,src.article,CYBLE)
        self.assertEqual(sum(CYBLE in c for c in self.archive.calls),3)

    def test_archive_error_page_with_200(self):
        self.archive.copies[CISA]=(OFFLINE,HTML)
        self.assertRaises(src.NoArchive,src.article,CISA)
        self.assertTrue(src.archive_error(OFFLINE))
        self.assertFalse(src.archive_error(page('cisa_advisory__archive.html')))
        self.assertTrue(src.archive_error(b'<title>Wayback Machine</title><p>Hrm. The Wayback Machine has not archived that URL.</p>'))

    def test_redirects_stay_on_archive(self):
        for location in ['https://evil-site.org/web/20261215221311id_/'+CISA,'http://web.archive.org/web/20261215221311id_/'+CISA,
                         'https://web.archive.org.evil-site.org/web/20261215221311id_/'+CISA,'https://user@web.archive.org/web/1id_/'+CISA]:
            with ar.connect() as db:db.execute('DELETE FROM state')
            self.archive.calls.clear()
            self.archive.plan[CISA]=[(302,dict(HTML,location=location),b'')]
            self.assertRaises(src.NoArchive,src.article,CISA)
            self.assertEqual(len(self.archive.calls),1,location)
        # A capture of another site is not accepted for this URL.
        with ar.connect() as db:db.execute('DELETE FROM state')
        self.archive.plan[CISA]=[(302,dict(HTML,location='/web/20261215221311id_/https://other-site.org/a'),b'')]
        self.assertRaises(src.NoArchive,src.article,CISA)
        # Endless redirects stop after five hops.
        with ar.connect() as db:db.execute('DELETE FROM state')
        self.archive.calls.clear()
        self.archive.plan[CISA]=[(302,dict(HTML,location='/web/2id_/'+CISA),b'')]
        self.assertRaises(src.NoArchive,src.article,CISA)
        self.assertEqual(len(self.archive.calls),6)
        # No capture timestamp in the final address.
        with ar.connect() as db:db.execute('DELETE FROM state')
        self.archive.plan[CISA]=[(200,HTML,page('cisa_advisory__archive.html'))]
        with self.assertRaises(src.ArchiveMiss) as e:src.archived(CISA,10**7)
        self.assertEqual(str(e.exception),'No capture date')

    def test_budget(self):
        budget=src.ArchiveBudget()
        urls=[CISA.replace('320a','3%02da'%i) for i in range(8)]
        failures=[]
        for u in urls:
            try:src.article(u,budget)
            except Exception as e:failures.append(type(e).__name__)
        self.assertEqual(failures,['NoArchive']*6+['HTTPStatusError']*2)
        self.assertEqual(len(self.archive.calls),6)
        # One attempt per page per investigation, even after a success.
        budget=src.ArchiveBudget();self.archive.calls.clear()
        self.assertEqual(src.article(CISA,budget)['archived'],'2026-12-15')
        self.assertRaises(httpx.HTTPStatusError,src.article,CISA,budget)
        self.assertEqual(len(self.archive.calls),2)

    def test_pdf_from_archive(self):
        self.archive.copies[CISA_PDF]=(pdf('Scattered Spider threat actors use social engineering against help desks.'),
                                      {'content-type':'application/pdf','location':''})
        d=src.article(CISA_PDF)
        self.assertEqual((d['url'],d['format'],d['archived']),(CISA_PDF,'PDF','2026-12-15'))
        self.assertIn('Scattered Spider threat actors',d['passages'][0])

    def test_toolbar_and_wrapped_links(self):
        body=(b'<html><head><title>Scattered Spider | CISA</title></head><body><!-- BEGIN WAYBACK TOOLBAR INSERT -->'
              b'<div id="wm-ipp"><p>The Wayback Machine - https://web.archive.org/web/20261215221311/https://www.cisa.gov/ toolbar text here.</p></div>'
              b'<!-- END WAYBACK TOOLBAR INSERT --><main><h1>Scattered Spider</h1><p>Scattered Spider threat actors have posed as help desk staff in calls to employees.</p>'
              b'<p>See <a href="https://web.archive.org/web/20261215221311/https://www.cisa.gov/sites/default/files/2023-11/aa23-320a_scattered_spider.pdf">the PDF</a> '
              b'and <a href="/web/20261215221311/https://www.ncsc.gov.uk/blog-post/incidents-impacting-retailers">the NCSC note</a> for detail.</p></main></body></html>')
        self.archive.copies[CISA]=(body,HTML)
        d=src.article(CISA)
        self.assertFalse([t for t in d['passages'] if 'Wayback' in t])
        self.assertEqual(sorted(d['references']),sorted([CISA_PDF,'https://www.ncsc.gov.uk/blog-post/incidents-impacting-retailers']))

    def test_new_publisher_from_archive(self):
        row=ar.document('threatresearch-sample.org','Scattered Spider profile',NEW,'',category='Headline',unreviewed=True)
        self.archive.copies[NEW]=(page('cyble_profile__archive.html'),HTML)
        with patch.object(public_reader,'read',side_effect=ValueError('Publisher HTTP 403')):
            d=src.matched_article(row,src.ArchiveBudget())
        self.assertEqual((d['url'],d['source'],d['archived']),(NEW,'threatresearch-sample.org','2026-12-01'))
        self.assertEqual((d['unreviewed'],d['iocs'],d['references'],d['relations']),(True,[],[],[]))
        self.assertTrue(d['passages'])
        self.assertEqual(evidence.tier(d),'New publisher · review')
        # Same type rules as the public reader.
        with ar.connect() as db:db.execute('DELETE FROM state')
        self.archive.copies[NEW]=(b'{"a":1}',{'content-type':'application/json','location':''})
        with patch.object(public_reader,'read',side_effect=ValueError('Publisher HTTP 403')):
            self.assertRaises(src.NoArchive,src.matched_article,row)
        # Other failures of the public reader never reach the archive.
        self.archive.calls.clear()
        for error in [ValueError('Publisher HTTP 404'),ValueError('Non-public destination'),TimeoutError()]:
            with patch.object(public_reader,'read',side_effect=error):
                self.assertRaises(type(error),src.matched_article,row)
        self.assertEqual(self.archive.calls,[])
        bad=dict(row,url='https://127.0.0.1/research/scattered-spider')
        with patch.object(public_reader,'read',side_effect=ValueError('Publisher HTTP 403')):
            self.assertRaises(ValueError,src.matched_article,bad)
        self.assertEqual(self.archive.calls,[])

FEED=(b'<?xml version="1.0"?><rss version="2.0"><channel><title>CISA</title><item><title>#StopRansomware: Scattered Spider</title>'
      b'<link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a</link><pubDate>Tue, 29 Jul 2025 12:00:00 GMT</pubDate>'
      b'<description>Updated advisory on Scattered Spider.</description></item></channel></rss>')

class FeedTests(Base):
    def test_archived_feed(self):
        self.archive.copies[CISA_FEED]=(FEED,{'content-type':'application/rss+xml','location':''})
        r=server.task('CISA',lambda:src.feed('CISA',src.ArchiveBudget()))
        self.assertEqual(r,dict(name='CISA',status='Archived copy',count=1,added=1))
        self.assertEqual(self.archive.calls[0],WB+'2id_/'+CISA_FEED)
        self.assertEqual(len(self.archive.calls),2)
        with ar.connect() as db:
            state=json.loads(db.execute("SELECT v FROM state WHERE k='feed-archived-CISA'").fetchone()[0])
        self.assertEqual((state['url'],state['archived']),(CISA_FEED,'2026-12-14'))
        d=self.stored(CISA)
        self.assertEqual((d['category'],d['source']),('Headline','CISA'))
        self.assertNotIn('archived',d)
        # No archived copy: the publisher's reason plus the note. Feeds that answer normally never use the archive.
        self.archive.copies.pop(CISA_FEED);self.archive.calls.clear()
        r=server.task('CISA',lambda:src.feed('CISA',src.ArchiveBudget()))
        self.assertEqual(r['status'],'HTTP 403 · no archived copy')
        self.assertEqual(len(self.archive.calls),1)
        self.site['https://www.microsoft.com/en-us/security/blog/feed/']=page('microsoft_feed__app.xml')
        self.archive.calls.clear()
        self.assertEqual(server.task('Microsoft Security',lambda:src.feed('Microsoft Security'))['status'],'OK')
        self.assertEqual(self.archive.calls,[])
        # Any other failure is reported as before.
        self.site[CISA_FEED]=refusal(CISA_FEED,500);self.site['https://www.cisa.gov/news-events/cybersecurity-advisories']=refusal(CISA,500)
        self.assertEqual(server.task('CISA',lambda:src.feed('CISA'))['status'],'HTTP 500')
        self.assertEqual(self.archive.calls,[])

class InvestigationTests(Base):
    def setUp(self):
        super().setUp()
        self.hits=[]
        self.stack.enter_context(patch.dict(os.environ,BRAVE_SEARCH_API_KEY='',OTX_API_KEY='',AI_PROVIDER=''))
        self.stack.enter_context(patch.object(discovery.time,'sleep'))
        self.stack.enter_context(patch.object(ranking,'fetch',side_effect=AssertionError('no model')))
        self.stack.enter_context(patch.object(extract,'fetch',side_effect=AssertionError('no model')))
        for fn in ('malpedia','live_posts','posts','bibliography','discover'):
            self.stack.enter_context(patch.object(src,fn,return_value=[]))
        self.stack.enter_context(patch.object(src,'FEEDS',{'CISA':CISA_FEED}))
    def investigate(self,q):
        self.assertTrue(server.lock.acquire(blocking=False))
        server.work(q,'quick',(),False)
        return server.profile(q)['discovery']
    def test_trace(self):
        self.archive.copies[CISA_FEED]=(FEED,{'content-type':'application/rss+xml','location':''})
        self.site[CYBLE]=refusal(CYBLE)
        self.store=[ar.document('Cyble','Scattered Spider profile',CYBLE,'Scattered Spider',category='Headline')]
        with ar.connect() as db:ar.persist(db,self.store)
        self.archive.plan[CYBLE]=[503]
        t=self.investigate('Scattered Spider')
        cisa=next(r for r in t['providers'] if r['name']=='CISA')
        self.assertEqual((cisa['status'],cisa['count']),('Archived copy',1))
        rows={p['url']:p for p in t['pages']}
        self.assertEqual((rows[CISA]['status'],rows[CISA]['archived']),('Read','2026-12-15'))
        self.assertEqual(rows[CYBLE]['status'],'Access denied · no archived copy')
        self.assertNotIn('archived',rows[CYBLE])
        self.assertEqual(t['stats']['archived'],1)
        self.assertTrue(self.stored(CISA)['full'])

    def thin(self,url,days=3,**extra):
        d=ar.document('The DFIR Report','From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira',url,'Contact us',
                      '2025-08-05',full=True,passages=['Copyright The DFIR Report. Contact us for private reports and threat intelligence.',
                      'Subscribe to receive the latest reports and services from The DFIR Report team.'],sections=['',''],**extra)
        with ar.connect() as db:
            ar.persist(db,[d])
            db.execute('UPDATE docs SET checked=?',((datetime.now(timezone.utc)-timedelta(days=days)).isoformat(timespec='seconds'),))
    def reads(self,url):return sum(c.args[0]==url for c in self.net.call_args_list)
    def test_thin_document_read_again(self):
        self.thin(DFIR)
        self.site[DFIR]=page('dfir_report__app.html')
        self.investigate('Akira')
        self.assertEqual(self.reads(DFIR),1)
        d=self.stored(DFIR)
        self.assertGreater(len(d['passages']),30)
        with ar.connect() as db:self.assertTrue(db.execute('SELECT 1 FROM state WHERE k=?',(discovery.reread_key(DFIR),)).fetchone())
        # Now a full document, read just now: cached.
        self.investigate('Akira')
        self.assertEqual(self.reads(DFIR),1)
    def test_thin_document_once_a_day(self):
        self.thin(DFIR)
        self.site[DFIR]=refusal(DFIR,500)
        self.investigate('Akira')
        self.assertEqual(self.reads(DFIR),1)
        self.investigate('Akira')
        self.assertEqual(self.reads(DFIR),1)
        with ar.connect() as db:
            db.execute('UPDATE state SET v=? WHERE k=?',(json.dumps(dict(url=DFIR,at=(datetime.now(timezone.utc)-timedelta(hours=25)).isoformat())),discovery.reread_key(DFIR)))
        self.investigate('Akira')
        self.assertEqual(self.reads(DFIR),2)
        # A thin document read within the last day, and imported or local documents, are left alone.
        self.assertEqual(discovery.thin(ar.corpus()),set())
        with ar.connect() as db:db.execute('DELETE FROM state');db.execute('DELETE FROM docs')
        self.thin(DFIR,days=0)
        self.assertEqual(discovery.thin(ar.corpus()),set())
        with ar.connect() as db:db.execute('DELETE FROM docs')
        self.thin(DFIR,imported=True)
        self.assertEqual(discovery.thin(ar.corpus()),set())
    def test_headline_documents_are_read(self):
        with ar.connect() as db:
            ar.persist(db,[ar.document('The DFIR Report','From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira',DFIR,'Headline',category='Headline')])
        self.site[DFIR]=page('dfir_report__app.html')
        self.investigate('Akira')
        self.assertEqual(self.reads(DFIR),1)
        self.assertTrue(self.stored(DFIR)['full'])

class PageImportTests(Base):
    def setUp(self):
        super().setUp()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token}
        self.reader=self.stack.enter_context(patch.object(public_reader,'read',side_effect=AssertionError('no request')))
    def send(self,url,body,name='page.html',kind='text/html',**kw):
        return self.client.post('/api/page',data={'url':url},files={'file':(name,body,kind)},headers=kw.get('headers',self.headers))
    def no_requests(self):
        self.net.assert_not_called();self.wb.assert_not_called();self.reader.assert_not_called()
    def test_recognized_publisher(self):
        r=self.send(MSFT+'?utm_source=x',page('microsoft_blog__app.html'))
        self.assertEqual(r.status_code,200,r.text)
        body=r.json()
        self.assertEqual((body['saved'],body['source'],body['url']),(1,'Microsoft Security',MSFT))
        self.assertTrue(body['title'].startswith('Octo Tempest'))
        self.assertGreater(body['passages'],100)
        d=self.stored(MSFT)
        self.assertTrue(d['imported'] and d['full'])
        self.assertFalse(d.get('unreviewed'))
        self.assertFalse(server.lock.locked())
        self.assertTrue(any(x['url']==MSFT for x in ar.profile('Octo Tempest')['docs']))
        self.no_requests()
    def test_new_publisher(self):
        r=self.send(NEW,page('cyble_profile__archive.html'),'Scattered Spider.HTM','application/octet-stream')
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual((r.json()['source'],r.json()['url']),('threatresearch-sample.org',NEW))
        d=self.stored(NEW)
        self.assertEqual((d['unreviewed'],d['imported'],d['iocs'],d['references'],d['relations'],d['name_links']),(True,True,[],[],[],[]))
        self.no_requests()
    def test_rejected(self):
        good=page('microsoft_blog__app.html')
        cases=[('http://www.microsoft.com/en-us/security/blog/2023/x/',good,'page.html','text/html',"public https"),
               (MSFT,good,'page.pdf','application/pdf','Unsupported file'),
               (MSFT,good,'page.txt','text/plain','Unsupported file'),
               (MSFT,pdf('Scattered Spider'),'page.html','text/html','PDF'),
               (MSFT,b'just some text without markup','page.html','text/html','Unsupported file'),
               (CYBLE,page('cyble_profile__app.html'),'page.html','text/html','challenge or access-denied'),
               (CISA,page('cisa_advisory__app.html'),'page.html','text/html','challenge or access-denied'),
               (MSFT,b'<html><head><title>Octo</title></head><body><p>Short.</p></body></html>','page.html','text/html','No article text'),
               ('https://www.microsoft.com/en-us/windows/blog-post/something',good,'page.html','text/html','Unsupported page address'),
               ('https://127.0.0.1/research/scattered-spider',good,'page.html','text/html','Unsupported page address'),
               ('https://'+'a'*2000+'.org/research/x',good,'page.html','text/html','public https')]
        for url,body,name,kind,message in cases:
            r=self.send(url,body,name,kind)
            self.assertEqual(r.status_code,400,(url,name,r.text))
            self.assertIn(message,r.json()['detail'],url)
        self.assertEqual(self.client.post('/api/page',data={'url':MSFT},headers=self.headers).status_code,400)
        self.assertEqual(self.client.post('/api/page',content=good,headers=dict(self.headers,**{'content-type':'text/html'})).status_code,400)
        self.assertEqual(self.send(MSFT,good,headers={}).status_code,403)
        self.assertEqual(self.send(MSFT,b'<p>'+b'x'*(5*1024*1024+70000)).status_code,413)
        self.assertTrue(server.lock.acquire(blocking=False))
        try:self.assertEqual(self.send(MSFT,good).status_code,409)
        finally:server.lock.release()
        self.assertFalse([d for d in ar.corpus() if d.get('imported')])
        self.no_requests()
    def test_inert_content(self):
        secret=Path(tmp.name)/'secret.txt';secret.write_text('PRIVATE-FILE-CONTENT')
        body=('<!DOCTYPE html [<!ENTITY leak SYSTEM "file://'+str(secret)+'">]><html><head><title>Scattered Spider notes</title>'
              '<meta http-equiv="refresh" content="0;url=https://redirect-target.org/research/elsewhere">'
              '<script>fetch("https://script-target.org/x")</script></head><body><main><h1>Scattered Spider notes</h1>'
              '<p>Scattered Spider operators called help desks and asked staff to reset multifactor authentication. &leak;</p>'
              '<iframe src="https://frame-target.org/research/frame"></iframe><object data="https://object-target.org/x.swf"></object>'
              '<p>The group later deployed ransomware after stealing data from cloud storage services.</p></main></body></html>').encode()
        r=self.send(NEW,body)
        self.assertEqual(r.status_code,200,r.text)
        d=self.stored(NEW)
        text=json.dumps(d)
        for value in ('PRIVATE-FILE-CONTENT','script-target','frame-target','object-target','redirect-target','fetch('):
            self.assertNotIn(value,text)
        self.assertEqual(len(d['passages']),2)
        self.no_requests()

class TeaserTests(TestCase):
    def test_related_post_cards(self):
        d=src.parse_publication(MSFT,page('microsoft_blog__app.html'),'Microsoft Security')
        last=d['passages'][-3:]
        self.assertTrue(all(evidence.TEASER.match(t) for t in last),last)
        self.assertTrue(last[0].startswith('December 14 19 min read Agentic offensive framework'))
        kept=d['passages'][:-3]
        self.assertFalse([t for t in kept if evidence.TEASER.match(t)])
        out=evidence.boilerplate([dict(d,passages=list(d['passages']),sections=list(d['sections']))],['Octo Tempest'])[0]
        self.assertEqual(out['passages'],kept)
        self.assertEqual(len(out['sections']),len(kept))
        for line in ['December 14, 2023 Octo Tempest began targeting help desks with social engineering calls.',
                     'November 1, 2023 update: Updated the Actions of objectives section to fix the list.',
                     'Dec 3 2025 the group published 19 new victims, which took about 10 min read time for analysts.']:
            self.assertFalse(evidence.TEASER.match(line),line)
        self.assertTrue(evidence.TEASER.match('Dec 3, 2025 4 min read Microsoft Defender update'))
