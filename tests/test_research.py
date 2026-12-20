"""Offline regression tests. No keys, session, or outbound requests required."""
import os
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import json
import sqlite3

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
from fastapi.testclient import TestClient
import archive as ar
import sources as src
import ranking,reader,server,config

class Tests(unittest.TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':self.client.get('/api/overview').json()['token']}

    def test_alias(self):
        self.assertEqual(ar.profile('Cozy Bear')['name'],'APT29')
        self.assertEqual(ar.profile('APT 29')['name'],'APT29')
        self.assertEqual(ar.profile('G0016')['name'],'APT29')
        self.assertFalse(ar.profile('APT2')['docs'])

    def test_isolation(self):
        self.assertEqual(self.client.post('/api/save',json={'q':'APT29'}).status_code,403)
        self.assertEqual(self.client.get('/api/status',headers={'host':'remote.invalid'}).status_code,403)
        self.assertEqual(self.client.post('/api/collect',headers=self.headers,json={'mode':'article','q':'https://127.0.0.1/'}).status_code,400)
        for url in ['http://unit42.paloaltonetworks.com/a','https://www.microsoft.com.attacker.test/security/blog/','https://user@www.microsoft.com/security/blog/a','https://www.microsoft.com:444/security/blog/']:
            self.assertFalse(src.approved(url))

    def test_post_normalization(self):
        post={'group_name':'Sample','post_title':'Fictional claim','discovered':'2026-06-25T11:24:17Z'}
        for variant in [[post],{'posts':[post]},[[post]]]:
            d=src.parse_posts(variant)
            self.assertEqual(d[0]['category'],'Claim')
            with ar.connect() as db: ar.persist(db,d)
        self.assertEqual(len(ar.profile('Sample')['docs']),1)
        self.assertFalse(ar.profile('Sample')['iocs'])
        with self.assertRaises(ValueError): src.parse_posts({'error':'down'})

    def test_indicator_validation(self):
        for s in ('127.0.0.1','invalid','fake[.]onion','999.1.1.1','https://localhost/path','CVE-2026-12345'):
            self.assertIsNone(ar.indicator(s))
        self.assertEqual(ar.indicator('8.8.8.8')['kind'],'IPv4')
        self.assertEqual(ar.indicator('a'*64)['kind'],'SHA-256')
        self.assertEqual(ar.indicator('EXAMPLE[.]ORG')['value'],'example.org')
        self.assertEqual(ar.indicator('hxxps://example[.]org/path')['kind'],'URL')

    def test_csv_and_snapshot(self):
        i=server.iocs()[0]
        self.assertNotIn(i['value'],server.export().body.decode())
        uid=server.save(server.Action(q='The Gentlemen'))['id']
        self.assertEqual(self.client.post('/api/review',headers=self.headers,json={'mode':'Approved','value':i['value']}).status_code,200)
        self.assertIn(i['value'],server.export().body.decode())
        self.assertEqual(server.saved(uid)['iocs'][0]['status'],'Pending')
        self.assertEqual(self.client.post('/api/review',headers=self.headers,json={'mode':'Approved','value':'unknown'}).status_code,400)

    def test_telegram_literal(self):
        path=str(Path(tmp.name)/'local.db')
        with patch.object(reader,'DB_PATH',path):
            reader._ensure_db()
            with sqlite3.connect(path) as db:
                db.execute("INSERT INTO telegram_messages(channel_username,message_id,message_text) VALUES('test',1,'CVE-2026-12345 and 192.0.2.1')")
            for v in ['CVE-2026-12345','192.0.2.1']:
                self.assertEqual(len(reader.search(v)),1)
                self.assertFalse(ar.profile(v)['docs'])

    def test_stix_relationship(self):
        bundle={'objects':[dict(id='g',type='intrusion-set',name='Example group',external_references=[dict(source_name='mitre-attack',external_id='G9900')]),
                           dict(id='s',type='malware',name='Sample'), dict(id='c',type='campaign',name='Older campaign'),
                           dict(id='r',type='relationship',source_ref='g',target_ref='s',relationship_type='uses'),
                           dict(id='a',type='relationship',source_ref='c',target_ref='g',relationship_type='attributed-to')]}
        result=src.parse_attack(bundle)[0]
        self.assertEqual(result['relations'],[['Malware','Sample'],['Campaign','Older campaign']])

    def test_article(self):
        url='https://www.microsoft.com/en-us/security/blog/2026/05/28/test/'
        body=('<article><h1>Example ransomware</h1><p>'+'Research '*15+'</p><h2>Indicators of compromise</h2><table><tr><th>Hash</th><th>Role</th></tr><tr><td>'+'a'*64+'</td><td>Encryptor</td></tr><tr><td>'+'b'*64+'</td><td>PsExec binary</td></tr></table></article>').encode()
        with patch.object(src,'fetch',return_value=body):
            d=src.article(url)
        self.assertEqual([i['value'] for i in d['iocs']],['a'*64])
        self.assertEqual(d['date'],'2026-05-28')
        rss=('<rss><channel><item><title>Example</title><link>'+url+'</link></item></channel></rss>').encode()
        feed=src.parse_feed('Microsoft Security',rss)
        with ar.connect() as db:
            ar.persist(db,[d])
            ar.persist(db,feed)
        self.assertEqual(len(ar.profile('Example ransomware')['iocs']),1)

    def test_otx_pagination(self):
        hit={'id':'a'*24,'name':'Example Group','description':'metadata'}
        result={'results':[hit,dict(hit,name='Unrelated')]}
        pages=[{'results':[dict(type='FileHash-SHA256',indicator='d'*64)],'next':'not followed'},
               {'results':[dict(type='domain',indicator='example.org')]}]
        with patch.dict(os.environ,OTX_API_KEY='fake'),patch.object(src,'fetch',side_effect=[result,*pages]) as req:
            d=src.pulses('Example Group',['Example Group'])
            self.assertEqual(len(d),1)
            self.assertEqual(len(d[0]['iocs']),2)
            self.assertIn('/indicators',req.call_args.args[0])

    def test_ai(self):
        p=ar.profile('The Gentlemen')
        with patch.dict(os.environ,AI_PROVIDER='kimi',KIMI_API_KEY='fake'),patch.object(ranking,'fetch') as req:
            for out in ('[]','[999]','[false]','["invented"]','[0]'):
                req.return_value={'choices':[{'message':{'content':out}}]}
                if out=='[0]':
                    selection=ranking.choose(p)
                    self.assertIn(selection[0]['text'],p['docs'][0]['summary'])
                else:
                    with self.assertRaises(ValueError): ranking.choose(p)
            self.assertNotIn(p['iocs'][0]['value'],str(req.call_args))

    def test_daily_failure(self):
        with patch.object(src,'fetch',side_effect=ValueError()),patch.dict(os.environ,ABUSECH_AUTH_KEY=''):
            server.lock.acquire()
            server.work('','daily')
        self.assertFalse(server.status()['running'])
        self.assertTrue(all(r['status'] not in ['OK','No match'] for r in server.status()['results']))
        self.assertEqual(len(ar.corpus()),12)

    def test_headline_to_full_article(self):
        url='https://www.microsoft.com/en-us/security/blog/2026/01/12/test/'
        headline=ar.document('Microsoft Security','Sample Group',url,'News',category='Headline')
        item=ar.indicator('d'*64,'Sample hash')
        full=ar.document('Microsoft Security','Sample Group',url,'Independent research',full=True,iocs=[item])
        with patch.object(src,'FEEDS',{'Microsoft Security':'fixture'}), patch.object(src,'feed',return_value=[headline]), \
             patch.object(src,'attack',return_value=[]),patch.object(src,'posts',return_value=[]), \
             patch.object(src,"fetch",side_effect=ValueError()),patch.object(src,'fox',return_value=[]),patch.object(src,'article',return_value=full):
            server.lock.acquire()
            server.work('','daily')
        p=ar.profile('Sample Group')
        self.assertEqual(len(p['docs']),1)
        self.assertTrue(p['docs'][0]['full'])
        self.assertEqual(p['iocs'][0]['value'],'d'*64)
        self.assertEqual(server.status()['results'][-1]['status'],'OK')
        self.assertEqual(server.task('Single article',lambda:full)['added'],0)

    def test_vt(self):
        with patch.dict(os.environ,VIRUSTOTAL_API_KEY='fake'),patch.object(src,'fetch',return_value={'data':{'attributes':{'last_analysis_stats':{'malicious':0}}}}) as req:
            src.vt('8.8.8.8')
            self.assertIn('/ip_addresses/',req.call_args.args[0])

    def test_existing_archive(self):
        with ar.connect() as db:
            db.execute("DELETE FROM state WHERE k='research-20261213'")
            db.execute("DELETE FROM docs WHERE payload LIKE '%bundled%'")
            ar.persist(db,src.parse_posts([dict(group_name='n0n',post_title='Test '+str(i),discovered='2026-12-09') for i in range(92)]))
        self.assertEqual(len(ar.profile('n0n')['docs']),92)
        old=server.save(server.Action(q='n0n'))['id']
        ar.setup()
        ar.setup()
        p=ar.profile('N0n')
        self.assertEqual(len(p['docs']),101)
        self.assertEqual(len(server.saved(old)['docs']),92)
        self.assertEqual(len(p['iocs']),4)
        self.assertTrue(all(i['status']=='Pending' for i in p['iocs']))
        self.assertEqual([d['source'] for d in p['docs'][:3]],['CybelAngel','SOCRadar','Comparitech'])
        self.assertFalse(any(e['label']=='RansomLook' for e in p['edges']))
        self.assertFalse(ar.profile('non')['docs'])
        self.assertEqual(ar.profile('n0n ransomware')['name'],'N0n')

    def test_research_urls(self):
        notes=json.loads((config.ROOT/'research.json').read_text(encoding='utf8'))
        for d in notes:
            self.assertTrue(src.approved(d['url']))
            self.assertEqual(src.canonical(d['url']),d['url'])
        for url in ['https://socradar.io.example.com/blog/foobar','https://socradar.io/blog/../other',
                    'https://socradar.io/blog/%2e%2e/other','https://cyble.com/wp-admin/',
                    'https://theregister.com/a/other','https://cyble.com@localhost/blog/']:
            self.assertFalse(src.approved(url))

    def test_discover(self):
        url='https://socradar.io/blog/actor-one-investigation/'
        rows=[dict(title='Actor One',url=url),dict(title='Actor One',url=url+'?tracking=1'),
              dict(title='Actor One',url='https://example.com/posts/'),dict(title='Actor One',url='https://cyble.com/blog/one/'),
              dict(title='Actor Ones',url='https://socradar.io/blog/ones/')]
        with patch.object(src,'fetch',return_value=rows):
            self.assertEqual(src.discover('socradar.io','Actor One'),[url])

    def test_bulk_import(self):
        urls=['https://cyble.com/threat-actor-profiles/sample/','https://www.fortra.com/blog/fixture']
        with patch.object(server.threading,'Thread') as thread:
            response=self.client.post('/api/collect',headers=self.headers,json=dict(mode='batch',urls=urls+[urls[0]]))
            self.assertEqual(response.status_code,200)
            self.assertEqual(thread.call_args.kwargs['args'][2],urls)
            server.lock.release()
        with patch.object(src,'article',side_effect=[ar.document('Cyble','Sample','https://cyble.com/blog/sample/','Research'),ValueError()]):
            server.lock.acquire()
            server.work('','batch',urls)
            self.assertEqual(sum(i['added'] for i in server.status()['results']),1)
            self.assertEqual(len(server.status()['results']),2)

    def test_mentions(self):
        d=ar.document('News','Monthly roundup','https://example.org/a','N0n and other groups',iocs=[ar.indicator('a'*64)])
        with ar.connect() as db: ar.persist(db,[d])
        self.assertNotIn('a'*64,[i['value'] for i in ar.profile('N0n')['iocs']])

    def test_article_preserves_notes(self):
        d=next(d for d in ar.corpus() if d.get('bundled') and d['iocs'])
        body=('<h1>N0n research</h1><p>'+'A report about N0n. '*10+'</p><h2>Indicators of Compromise</h2><table><tr><th>Type</th><th>Indicator</th><th>Context</th></tr><tr><td>SHA-256</td><td>'+'f'*64+'</td><td>another.example.org</td></tr></table>').encode()
        with patch.object(src,'fetch',return_value=body):
            with ar.connect() as db: ar.persist(db,[src.article(d['url'])])
        p=ar.profile('N0n')
        self.assertEqual(len(p['docs']),9)
        self.assertEqual(len(p['iocs']),5)
        self.assertEqual(p['docs'][1]['summary'],d['summary'])
        self.assertTrue(p['docs'][1]['full'])

if __name__=='__main__': unittest.main()
