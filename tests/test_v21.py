"""Exercise collection, analysis, reports and PDFs in a disposable, offline archive."""
import io
import os
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
import json

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
from fastapi.testclient import TestClient
import server, sources as src, config, ranking, archive as ar, pdf_reader, analysis21
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, DecodedStreamObject

TOPIC='Mock Finch'
URL='https://blog.talosintelligence.com/mock-finch/'
PDF='https://www.cisa.gov/sites/default/files/mock-finch.pdf'
HASH='f1'*32
def pdf():
    writer=PdfWriter()
    writer.add_metadata({'/Title':TOPIC+' research'})
    for text in ['Mock Finch was observed on October 10, 2025. This is a fictional report.', 'Indicators of compromise','SHA-256 '+HASH]:
        p=writer.add_blank_page(660,780)
        font=DictionaryObject({NameObject('/Type'):NameObject('/Font'),NameObject('/Subtype'):NameObject('/Type1'),NameObject('/BaseFont'):NameObject('/Helvetica')})
        p[NameObject('/Resources')]=DictionaryObject({NameObject('/Font'):DictionaryObject({NameObject('/F1'):font})})
        contents=DecodedStreamObject()
        contents.set_data(('BT /F1 10 Tf 20 650 Td ('+text+') Tj ET').encode())
        p[NameObject('/Contents')]=writer._add_object(contents)
    out=io.BytesIO()
    writer.write(out)
    return out.getvalue()

class TestResearch(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token,'content-type':'application/pdf'}
    def store(self,*docs):
        with ar.connect() as db:ar.persist(db,docs)
    def test_unseeded_discovery(self):
        self.assertFalse(ar.profile(TOPIC)['docs'])
        def offline(url,**kwargs):
            if url==src.FEEDS['Cisco Talos']:
                return ('<rss><channel><item><title>Mock Finch</title><link>'+URL+'</link></item><item><title>Other</title><link>https://blog.talosintelligence.com/unrelated/</link></item></channel></rss>').encode()
            if url==URL:
                return ('<article><h1>Mock Finch</h1><p>Mock Finch researchers observed this fictional activity on 2025-09-12.</p><a href="'+PDF+'">Source</a><h2>IOCs</h2><pre>'+HASH+'</pre></article>').encode()
            if url==PDF:return pdf()
            raise ValueError()
        with patch.object(src,'fetch',side_effect=offline) as req:
            server.lock.acquire()
            server.work(TOPIC,'discover')
            self.assertFalse(any('/unrelated/' in c.args[0] for c in req.call_args_list))
        p=ar.profile(TOPIC)
        self.assertEqual(len(p['docs']),2)
        self.assertEqual(p['counts']['overlap'],1)
        self.assertEqual(p['iocs'][0]['publishers'],2)
        self.assertEqual(p['iocs'][0]['groups'],1)
        self.assertEqual(p['iocs'][0]['status'],'Pending')
        self.assertTrue(any(t['date']=='2025-10-10' for t in p['timeline']))
        self.assertTrue(any(e['page']==3 for e in p['iocs'][0]['evidence']))
    def test_local_pdf(self):
        file=pdf()
        self.assertEqual(self.client.post('/api/pdf',content=file).status_code,403)
        for _ in range(2):
            r=self.client.post('/api/pdf?published=2026-01-05',headers=self.headers,content=file)
            self.assertEqual(r.status_code,200,r.text)
        p=ar.profile(TOPIC)
        self.assertEqual(len(p['docs']),1)
        self.assertEqual(p['docs'][0]['page_map'],[1,2,3])
        self.assertTrue(p['docs'][0]['local'])
        self.assertEqual(p['iocs'][0]['publishers'],0)
        self.assertEqual(src.discovery_candidates(p['docs'],[TOPIC]),[])
        with patch.dict(os.environ,AI_PROVIDER='kimi',KIMI_API_KEY='fake'),patch.object(ranking,'fetch') as mock:
            r=server.save(server.Action(mode='ai',q=TOPIC))
            mock.assert_not_called()
            self.assertIn('warning',server.saved(r['id']))
    def test_pdf_reject(self):
        for data in (b'x',b'%PDF-wrong',b'%PDF-'+b'1'*pdf_reader.MAX_BYTES):
            with self.assertRaises(ValueError):pdf_reader.extract(data)
    def test_flags(self):
        for i,(num,month) in enumerate([(42,'June'),(56,'June'),(15,'May')]):
            self.store(ar.document('Source '+str(i),TOPIC,URL+str(i),
                f'Mock Finch reported {num} named claims in {month} 2026. '+('It encrypts files.' if i==0 else 'It does not encrypt files.')))
        p=ar.profile(TOPIC)
        self.assertEqual(len(p['totals']),3)
        self.assertEqual(len(p['checks']),2)
        flag=next(x for x in p['checks'] if x['label']=='Conflicting totals')
        self.assertEqual(len(flag['docs']),2)
        self.assertNotIn('15',flag['text'])
    def test_claim_repeats(self):
        body=b'<rss><channel><item><title>Mock Finch has just published a new victim : Fixture Inc</title><pubDate>Wed, 03 Jun 2026 04:13:00 GMT</pubDate></item></channel></rss>'
        with patch.dict(os.environ,RANSOMWARE_LIVE_API_KEY=''),patch.object(src,'fetch',return_value=body):
            self.store(*src.live_posts(),*src.parse_posts([dict(group=TOPIC,victim='Fixture Inc.',date='2026-06-03')]))
        p=ar.profile(TOPIC)
        self.assertEqual(p['counts']['repeated'],1)
        self.assertEqual(p['counts']['trackers'],{'ransomware.live':1,'RansomLook':1})
        self.assertEqual(len(p['timeline']),2)
    def test_kev(self):
        with patch.object(src,'fetch',return_value={'vulnerabilities':[dict(cveID='CVE-2026-12345',vendorProject='Fixture',product='Product')]}):
            self.assertEqual(src.kev()['added'],1)
            self.assertEqual(src.kev()['added'],0)
        self.store(ar.document('Cisco Talos',TOPIC,URL,'CVE-2026-12345 and CVE-2026-23345 were discussed.'))
        self.assertEqual(server.kev('fixture')['count'],1)
        a,b=ar.profile(TOPIC)['cves']
        self.assertTrue(a['kev'])
        self.assertFalse(b['kev'])
    def test_kimi(self):
        quote='Mock Finch activity was reported during a review of several incidents.'
        self.store(ar.document('Cisco Talos',TOPIC,URL,quote,date='2026-06-01'),
                   ar.document('Local PDF',TOPIC,'local-pdf:123','THIS IS PRIVATE',local=True))
        p=ar.profile(TOPIC)
        text='Mock Finch reporting warrants further attribution review.'
        with patch.dict(os.environ,AI_PROVIDER='kimi',KIMI_API_KEY='fake'),patch.object(ranking,'fetch') as req:
            for eid,wording,claim in [('E9',quote,text),('E1',quote+' extra',text),('E1',quote,text+' 567 victims.'),('E1',quote,text)]:
                req.return_value={'choices':[{'message':{'content':json.dumps([dict(text=claim,citations=[dict(id=eid,quote=wording)])])}}]}
                if (eid,wording,claim)==('E1',quote,text):
                    draft=ranking.assess(p)[0]
                    self.assertEqual(draft['support'][0]['quote'],quote)
                    self.assertEqual(draft['doc'],p['docs'][0]['id'])
                else:
                    with self.assertRaises(ValueError):ranking.assess(p)
            self.assertNotIn('THIS IS PRIVATE',str(req.call_args))
    def test_registry(self):
        for url in src.FEEDS.values():self.assertTrue(src.approved(url),url)
        self.assertTrue(src.approved(PDF))
        for url in ['https://blog.talosintelligence.com.evil.invalid/r','https://www.cisa.gov/sites/default/files/%2e%2e/t','https://www.cert-in.org.in/s2cMainServlet?foo=bar','https://unit42.paloaltonetworks.com/example.zip']:
            self.assertFalse(src.approved(url))
        body=b'<a href="/s2cMainServlet?VLCODE=CIAD-2026-0064&amp;pageid=PUBVLNOTES02">Mock Finch report bulletin</a>'
        with patch.object(src,'fetch',return_value=body):
            self.assertIn('VLCODE=CIAD-2026-0064',src.feed('CERT-In')[0]['url'])
    def test_bibliography(self):
        bib=('@misc{demo,\n title={Mock Finch activity},\n url={'+URL+'},\n}\n').encode()
        with patch.object(src,'fetch',return_value=bib) as req:
            self.assertEqual(src.bibliography([TOPIC])[0]['url'],URL)
            self.assertEqual(src.bibliography(['Mock Finches']),[])
            self.assertEqual(req.call_count,1)
    def test_independent_iocs(self):
        for source,url in [('Cisco Talos',URL),('CISA',PDF)]:
            self.store(ar.document(source,TOPIC,url,source+' report',iocs=[ar.indicator(HASH.upper())]))
        row=ar.profile(TOPIC)['iocs'][0]
        self.assertEqual(row['groups'],2)
        self.assertEqual(row['value'],HASH)
    def test_enrich(self):
        with patch.dict(os.environ,ABUSECH_AUTH_KEY='fake',URLSCAN_API_KEY='fake',GREYNOISE_API_KEY='fake'),patch.object(src,'fetch',side_effect=[{'query_status':'ok','data':[{'signature':'Fixture'}]},{'total':2},{'noise':False}]) as mock:
            self.assertIn('Fixture',src.lookup('bazaar',HASH))
            self.assertIn('2',src.lookup('urlscan','example.org'))
            self.assertIn('False',src.lookup('noise','8.8.8.8'))
            self.assertIn('/search/',mock.call_args_list[1].args[0])
    def test_unlabelled(self):
        self.assertFalse(analysis21.text_iocs('example.org\n'+HASH+'\n8.8.8.8'))
        self.assertEqual(len(analysis21.text_iocs('IOCs\n'+HASH+'\nbenign 8.8.8.8\nReferences\n8.8.8.8')),1)
