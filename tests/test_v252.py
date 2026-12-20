"""2.5.2: background extraction, duplicate articles, navigation text, name variants, platforms and sectors.
Disposable SQLite databases, invented excerpts and simulated Kimi replies. No network."""
import tempfile
from pathlib import Path
import os
import json
import copy
from unittest import TestCase, skipUnless
from unittest.mock import patch
from fastapi.testclient import TestClient

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, discovery, server, logbook, sources, extract, evidence, analysis21

TOPIC='Cedar Glass'
KIMI={'AI_PROVIDER':'kimi','KIMI_API_KEY':'offline-model'}
SS7=Path('/home/claude/runs2/ss7.json')
SIDEBAR=('Featured CrowdStrike’s OpenClaw Research Exposes the Limits of LLM Self-Enforced Security Dec 10, 2026 '
         'New Details Emerge on VAPOR PANDA’s Ongoing Global ARTEX Campaign Dec 10, 2026')
MGM=('On September 13, 2023, MGM Resorts and Caesars Palace publicly disclosed ransomware attacks that were later attributed '
     'to the group. In June 2024 a suspect was arrested in Spain.')

def reply(items):
    return {'choices':[{'message':{'content':json.dumps(items)}}]}

def article(source,url,lines,title=TOPIC+' report',date='2026-01-10',**extra):
    lines=[lines] if isinstance(lines,str) else lines
    return ar.document(source,title,url,lines[0],date,'Research',full=True,passages=lines,sections=['']*len(lines),**extra)

class Base(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token}
        p=patch.object(extract.time,'sleep');p.start();self.addCleanup(p.stop)
        p=patch.object(extract,'BUNDLED',Path(tmp.name)/'absent.json');p.start();self.addCleanup(p.stop)
    def store(self,*docs):
        with ar.connect() as db:ar.persist(db,list(docs))
        return [d['id'] for d in docs]
    def facts(self,uid,*items):
        extract.store(uid,TOPIC,dict(model='test',chars=1,items=list(items)))
    def wait(self):
        self.assertTrue(server.lock.acquire(timeout=10));server.lock.release()
        return self.client.get('/api/status').json()

class JobTests(Base):
    LINE='Cedar Glass used Rclone to copy files during the January 2026 intrusion.'
    def trace(self):
        return dict(mode='quick',started='2026-01-01T00:00:00+00:00',queries=[dict(term=TOPIC)],stage='Complete',extraction='Off',assessment='Off')
    def test_background_job_and_history(self):
        self.store(article('Cisco Talos','https://blog.talosintelligence.com/cedar/',self.LINE))
        with ar.connect() as db:
            db.execute('INSERT INTO state VALUES(?,?)',(discovery.state_key(TOPIC),json.dumps(dict(trace=self.trace(),draft=[]))))
        old=logbook.start(TOPIC,'local');logbook.finish(old,ar.profile(TOPIC))
        with ar.connect() as db:before=db.execute('SELECT * FROM investigations WHERE id=?',(old,)).fetchone()
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch',return_value=reply([dict(kind='tool',label='Rclone',quote=self.LINE)])):
            start=self.client.post('/api/extract',json={'q':TOPIC},headers=self.headers).json()
            self.assertEqual((start['running'],start['job'],start['subject']),(True,'extract',TOPIC))
            done=self.wait()
            self.assertFalse(server.lock.locked())
            self.assertEqual((done['running'],done['job'],done['subject']),(False,'extract',TOPIC))
            r=done['extract']
            self.assertEqual((r['requested'],r['stored'],r['failed'],r['items'],r['returned']),(1,1,0,1,1))
            self.assertEqual(r['summary'],'1 of 1 reports · 1 items kept of 1 returned')
            self.assertEqual(done['results'],[dict(name='Kimi extraction',status='OK',count=1,added=1)])
            uid=done['history_id']
            rows={x['id']:x for x in self.client.get('/api/investigations').json()}
            self.assertEqual((rows[uid]['mode'],rows[uid]['queries'],rows[uid]['status']),('extract',0,'Saved'))
            snap=logbook.read(uid)
            self.assertEqual(snap['intel']['tools'][0]['label'],'Rclone')
            self.assertEqual(snap['discovery']['extraction'],r['summary'])
            with ar.connect() as db:
                self.assertEqual(tuple(db.execute('SELECT * FROM investigations WHERE id=?',(old,)).fetchone()),tuple(before))
                t=json.loads(db.execute('SELECT v FROM state WHERE k=?',(discovery.state_key(TOPIC),)).fetchone()[0])['trace']
            self.assertEqual(t['extraction'],r['summary']);self.assertTrue(t['extracted'])
            self.assertEqual({k:v for k,v in t.items() if k not in ('extraction','extracted')},{k:v for k,v in self.trace().items() if k!='extraction'})
            # A crash-recovery snapshot of the same discovery run still counts as the same run.
            self.assertTrue(discovery.same_run(t,self.trace()))
            self.assertFalse(discovery.same_run(dict(t,started='later'),self.trace()))
            # Nothing left to read: no new History entry.
            self.client.post('/api/extract',json={'q':TOPIC},headers=self.headers)
            again=self.wait()
        self.assertEqual((again['extract']['requested'],again['history_id'],again['extract']['summary']),(0,None,'Up to date'))
        self.assertEqual(len(logbook.entries()),2)

    def test_busy_failure_and_no_trace(self):
        self.store(article('Cisco Talos','https://blog.talosintelligence.com/cedar/',self.LINE))
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch',return_value=reply([])) as model:
            self.assertTrue(server.lock.acquire(blocking=False))
            try:self.assertEqual(self.client.post('/api/extract',json={'q':TOPIC},headers=self.headers).status_code,409)
            finally:server.lock.release()
            model.assert_not_called()
            self.assertEqual(self.client.post('/api/extract',json={'q':'x'},headers=self.headers).status_code,400)
            with patch.object(extract,'run',side_effect=RuntimeError('private detail')):
                self.client.post('/api/extract',json={'q':TOPIC},headers=self.headers)
                done=self.wait()
        self.assertFalse(server.lock.locked())
        self.assertEqual((done['running'],done['job'],done['history_id']),(False,'extract',None))
        r=done['extract']
        self.assertEqual((r['requested'],r['stored'],r['items'],r['error']),(0,0,0,'Unexpected format or unavailable'))
        self.assertEqual(r['summary'],'No result · Unexpected format or unavailable')
        self.assertNotIn('private',json.dumps(done))
        self.assertEqual(logbook.entries(),[])
        # No discovery trace existed, so none was created.
        with ar.connect() as db:self.assertIsNone(db.execute('SELECT 1 FROM state WHERE k=?',(discovery.state_key(TOPIC),)).fetchone())

    def test_collect_jobs_are_labelled(self):
        with patch.object(server.threading,'Thread'):
            data=server.collect(server.Action(mode='quick',q='Example'))
            try:self.assertEqual(data['job'],'collect')
            finally:server.lock.release()
        with patch.object(discovery,'investigate',side_effect=RuntimeError('x')):
            self.assertTrue(server.lock.acquire(blocking=False))
            server.work('Example','standard')
        self.assertEqual((server.progress['job'],server.progress['running']),('collect',False))
        self.assertFalse(server.lock.locked())
        server.progress={'running':False,'results':[]}

class DocumentTests(Base):
    BODY=['Cedar Glass operators called the help desk and reset passwords for privileged accounts.',
          'Cedar Glass then used Rclone to copy files to cloud storage before extortion.']
    def test_duplicates_collapse(self):
        a,b=self.store(article('Unit 42','https://unit42.paloaltonetworks.com/cedar/',self.BODY,iocs=[ar.indicator('a'*64)]),
                       article('Unit 42','https://unit42.paloaltonetworks.com/cedar-copy/',self.BODY,iocs=[ar.indicator('b'*64)]))
        c,=self.store(article('Cisco Talos','https://blog.talosintelligence.com/cedar/',self.BODY,date='2025-01-01'))
        kept=max(a,b);other=min(a,b)
        p=ar.profile(TOPIC)
        research=[d for d in p['docs'] if d['category']=='Research']
        # Same body from another publisher is a separate report. The copy extraction would keep stays.
        self.assertEqual(sorted(d['id'] for d in research),sorted([kept,c]))
        doc=next(d for d in research if d['id']==kept)
        self.assertEqual(len(doc['also']),1)
        self.assertNotIn(doc['url'],doc['also'])
        self.assertEqual(p['coverage']['Public research'],2)
        self.assertEqual(sum(t['label']=='Publication' for t in p['timeline']),2)
        self.assertEqual({i['value'] for i in p['iocs']}>={'a'*64,'b'*64},True)
        self.assertEqual([d['id'] for d in extract.eligible(p) if d['source']=='Unit 42'],[kept])
        # Facts stored only for the other copy keep that copy on screen.
        self.facts(other,dict(kind='tool',label='Rclone',quote=self.BODY[1][:60]))
        p=ar.profile(TOPIC)
        self.assertIn(other,[d['id'] for d in p['docs']]);self.assertNotIn(kept,[d['id'] for d in p['docs']])
        self.assertEqual(p['intel']['tools'][0]['docs'],[other])

    def test_rules(self):
        self.assertTrue(evidence.headlines(SIDEBAR))
        self.assertTrue(evidence.headlines('Threat Hunting & Intel New Details Emerge on VAPOR PANDA 12/10/26 CrowdStrike Responds to Exploitation of CVE-2026-142748 12/09/26'))
        self.assertFalse(evidence.headlines(MGM))
        self.assertFalse(evidence.headlines('Between March 1, 2024 and 2024-04-03 the group attacked several hospitals across the region'))
        self.assertFalse(evidence.headlines('Report published Dec 10, 2026'))
        for s in ('Sign up now to receive the latest notifications and updates from CrowdStrike','Check out this upcoming webinar: Hunting SCATTERED SPIDER',
                  'Learn more about how Falcon protects enterprises.','Read more: our earlier report','Share this article','Register now for the summit'):
            self.assertTrue(evidence.PROMO.match(s),s)
        for s in ('Subscribers of the service were targeted by Cedar Glass.','The report says to sign up for alerts.'):
            self.assertFalse(evidence.PROMO.match(s),s)

    def test_navigation_removed_from_profile(self):
        promo='Sign up now to receive the latest notifications and updates from CrowdStrike'
        nav='Threat Hunting & Intel New Details Emerge 12/10/26 CrowdStrike Responds to Exploitation of CVE-2026-142748 (NemesIIS) 12/09/26'
        a=[SIDEBAR,nav,'Cedar Glass exploited CVE-2015-2291 in a vulnerable driver to disable security tools.',MGM,promo]
        b=[SIDEBAR,nav,'Cedar Glass abused ScreenConnect to keep access to compromised hosts.',promo]
        x,y=self.store(dict(article('CrowdStrike','https://www.crowdstrike.com/blog/cedar-one/',a),sections=['','','Intro','Intro','Related']),
                       article('CrowdStrike','https://www.crowdstrike.com/blog/cedar-two/',b,title='Cedar Glass second report'))
        only,=self.store(article('Unit 42','https://unit42.paloaltonetworks.com/cedar-list/',[SIDEBAR]))
        p=ar.profile(TOPIC);docs={d['id']:d for d in p['docs']}
        self.assertEqual(docs[x]['passages'],a[2:4]);self.assertEqual(docs[x]['sections'],['Intro','Intro'])
        self.assertEqual(docs[y]['passages'],[b[2]])
        self.assertEqual(docs[only]['passages'],[SIDEBAR])     # never emptied
        self.assertEqual(sorted(c['value'] for c in p['cves']),['CVE-2015-2291'])
        self.assertNotIn('Featured',docs[x]['summary'])
        # A repeated passage stays when the copies are one article under the same title.
        s,t=evidence.boilerplate([article('Unit 42','u1',['Shared line about something else entirely.','One']),
                                  article('Unit 42','u2',['Shared line about something else entirely.','Two'])],[TOPIC])
        self.assertEqual(len(s['passages']),2)
        # A long statement about the subject repeated in two reports is kept.
        long='Cedar Glass '+'is a financially motivated group that phones help desks and resets credentials '*3
        s,t=evidence.boilerplate([article('Unit 42','u1',[long,'One']),article('Unit 42','u2',[long,'Two'],title='Other')],[TOPIC])
        self.assertIn(long,s['passages'])
        # PDFs keep dated tables.
        pdf=dict(article('FBI IC3','https://www.ic3.gov/x.pdf',['a',SIDEBAR]),page_map=[1,2])
        self.assertEqual(evidence.boilerplate([pdf],[TOPIC])[0]['page_map'],[1,2])

    def test_stale_quotes_ignored(self):
        line='Cedar Glass used Rclone and AnyDesk during intrusions in 2025.'
        uid,=self.store(article('Unit 42','https://unit42.paloaltonetworks.com/cedar/',[line,SIDEBAR]))
        self.facts(uid,dict(kind='tool',label='Rclone',quote=line[:40]),dict(kind='tool',label='OpenClaw',quote=SIDEBAR[:70]))
        self.assertEqual([e['label'] for e in ar.profile(TOPIC)['intel']['tools']],['Rclone'])

    def test_parse_time_navigation(self):
        page=b'''<html><head><title>t</title></head><body><main><article class="post tag-social-engineering category-featured">
        <h1>Cedar Glass report</h1>
        <div class="sidebar-widget"><h3>Popular posts heading in sidebar</h3><p>Cedar Glass sidebar paragraph that should never be read as article text.</p></div>
        <h2>Initial access</h2>
        <p>Cedar Glass operators phoned the help desk and asked for a password reset for an executive.</p>
        <ul><li>They used <a href="https://example.org/x">Rclone</a> to copy files to cloud storage after gaining access to the file server.</li></ul>
        <p><a href="https://example.org/a">A long linked related article headline that fills the whole block</a></p>
        <section id="related"><p>Related: another Cedar Glass article from last year about different victims.</p></section>
        <ul class="share_buttons"><li>Share this page with colleagues on social networks please.</li></ul>
        <h2>Impact</h2>
        <p>Cedar Glass encrypted virtual machines on hypervisors after stealing data from the victims.</p>
        </article></main></body></html>'''
        d=sources.parse_publication('https://unit42.paloaltonetworks.com/cedar/',page,'Unit 42')
        self.assertEqual(len(d['passages']),3)
        self.assertIn('Rclone',d['passages'][1])
        self.assertEqual(d['sections'],['Initial access','Initial access','Impact'])
        self.assertNotIn('sidebar',' '.join(d['passages']))

    @skipUnless(SS7.exists(),'real export not available')
    def test_real_export(self):
        p=json.loads(SS7.read_text(encoding='utf8'))
        docs=evidence.boilerplate(copy.deepcopy(p['docs']),[p['name'],*p['aliases']])
        for d in docs:
            if d.get('sections'):self.assertEqual(len(d['sections']),len(d['passages']))
        found={c['value'] for c in analysis21.checks(dict(name=p['name'],aliases=p['aliases'],docs=docs,iocs=[]))['cves']}
        self.assertNotIn('CVE-2026-142748',found)
        self.assertLessEqual({'CVE-2021-35464','CVE-2015-2291'},found)
        # Every quote the export cites is still present after filtering.
        held={d['id']:extract.current(d) for d in docs}
        for field in ('tools','malware','sectors','techniques'):
            for e in p['intel'][field]:
                for s in e['support']:self.assertIn(s['quote'],held[s['doc']])

class IntelTests(Base):
    def test_name_variants_catalog_and_platforms(self):
        a=['Cedar Glass deployed ALPHV and later BlackCat/AlphV payloads with ADRecon.ps1 and Akira v2 and Akira samples.',
           'Cedar Glass ran PowerShell and PowerTool, then logged in to Okta, VMware vSphere/ESXi and the Snowflake console with OktaPhish.']
        b=['Cedar Glass used ALPHV, also written BlackCat, BlackCat / ALPHV or ALPHV/BlackCat, with ADRecon and Akira_v2 and Ngrok.']
        x,=self.store(article('Unit 42','https://unit42.paloaltonetworks.com/cedar/',a))
        y,=self.store(article('Cisco Talos','https://blog.talosintelligence.com/cedar/',b))
        prof,=self.store(ar.document('MITRE ATT&CK',TOPIC,'https://attack.mitre.org/groups/G9901/','Fictional catalog entry.','2026-01-01','Profile',
                         external='G9901',aliases=[],relations=[['Tool','S0508 · ngrok'],['Malware','S1068 · BlackCat'],['Tool','S0002 · Mimikatz']]))
        def item(kind,label,doc):return dict(kind=kind,label=label,quote=doc[0] if label in doc[0] else doc[1])
        self.facts(x,*[item('malware',l,a) for l in ('ALPHV','BlackCat/AlphV','Akira v2','Akira')],
                   *[item('tool',l,a) for l in ('ADRecon.ps1','PowerShell','PowerTool','Okta','VMware vSphere/ESXi','Snowflake','OktaPhish')],
                   dict(kind='platform',label='Snowflake',quote=a[1]))
        self.facts(y,*[dict(kind='malware',label=l,quote=b[0]) for l in ('ALPHV','BlackCat','BlackCat / ALPHV','ALPHV/BlackCat','Akira_v2')],
                   *[dict(kind='tool',label=l,quote=b[0]) for l in ('ADRecon','Ngrok')])
        intel=ar.profile(TOPIC)['intel']
        mal={e['label']:e for e in intel['malware']}
        self.assertEqual(sorted(mal),['ALPHV','Akira','Akira v2'])
        self.assertEqual(sorted(mal['ALPHV']['aliases']),sorted(['BlackCat','BlackCat/AlphV','BlackCat / ALPHV','ALPHV/BlackCat']))
        self.assertEqual((mal['ALPHV']['groups'],mal['ALPHV']['docs'][-1]),(2,prof))
        self.assertEqual(mal['Akira v2']['aliases'],['Akira_v2'])
        self.assertEqual(mal['Akira']['aliases'],[])
        tools={e['label']:e for e in intel['tools']}
        self.assertEqual(sorted(tools),['ADRecon','Mimikatz','Ngrok','OktaPhish','PowerShell','PowerTool'])
        self.assertEqual(tools['ADRecon']['aliases'],['ADRecon.ps1'])
        self.assertIn(prof,tools['Ngrok']['docs']);self.assertEqual(tools['Ngrok']['aliases'],[])
        self.assertEqual((tools['Mimikatz']['confidence'],tools['Mimikatz']['support'],tools['Mimikatz']['basis']),
                         ('Catalog',[],'MITRE ATT&CK catalog relation only'))
        self.assertEqual(intel['tools'][-1]['label'],'Mimikatz')
        plat={e['label']:e for e in intel['platforms']}
        self.assertEqual(sorted(plat),['Okta','Snowflake','VMware vSphere/ESXi'])
        self.assertEqual(plat['Snowflake']['docs'],[x])

    def test_platform_kind_and_prompt(self):
        text='Title\nCedar Glass logged in to the Okta admin console with stolen session cookies.'
        q=text.split('\n')[1]
        out=extract.validate([dict(kind='platform',label='Okta',quote=q),dict(kind='platform',label='Azure',quote=q)],text,{})
        self.assertEqual(out,[dict(kind='platform',label='Okta',quote=q)])
        self.assertIn('platform: a product, service or environment of the victim',extract.SYSTEM)
        self.assertIn('When unsure between tool and platform, use platform.',extract.SYSTEM)
        self.assertIn('not when it lists sectors of impersonated brands or of readers',extract.SYSTEM)

    def test_sector_keywords(self):
        self.assertEqual(set(extract.SECTOR_WORDS),set(extract.SECTORS))
        lines=['Cedar Glass attacked two hospitals and a clinic network in Ohio last spring.',
               'Cedar Glass targeted pharmaceutical manufacturers and drug distributors.',
               'Cedar Glass impersonated brands that readers would trust in many industries.',
               'Cedar Glass breached a law firm and an attorney network in Texas.']
        text='\n'.join(['Title',*lines])
        raw=[dict(kind='sector',label='Healthcare',quote=lines[0]),dict(kind='sector',label='Healthcare',quote=lines[1]),
             dict(kind='sector',label='Pharmaceuticals',quote=lines[1]),dict(kind='sector',label='Retail',quote=lines[2]),
             dict(kind='sector',label='Legal',quote=lines[3])]
        self.assertEqual([(i['label'],i['quote']) for i in extract.validate(raw,text,{})],
                         [('Healthcare',lines[0]),('Pharmaceuticals',lines[1]),('Legal',lines[3])])
        for label,quote,ok in [('Retail','UK retailers and their stores',True),('Retail','The data was stored offsite',False),
                               ('Hospitality','casino and hotel operators',True),('Financial services','an investigation began',False),
                               ('Professional services','business process outsourcing (BPO) firms',True),('Technology','cloud/tech companies',True),
                               ('Transportation and logistics','airline and freight companies',True),('Telecommunications','mobile carriers',True)]:
            self.assertEqual(extract.sector(label,quote),ok,(label,quote))
        # Stored items from before 2.5.2 are checked the same way.
        uid,=self.store(article('Unit 42','https://unit42.paloaltonetworks.com/cedar/',lines))
        self.facts(uid,*[dict(it,quote=it['quote']) for it in raw])
        self.assertEqual(sorted(e['label'] for e in ar.profile(TOPIC)['intel']['sectors']),['Healthcare','Legal','Pharmaceuticals'])


class LateFixes(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db');ar.setup()
    def test_cve_newer_than_the_report_is_ignored(self):
        with ar.connect() as db:ar.persist(db,[ar.document('Sophos X-Ops','Violet Kite report','https://news.sophos.com/en-us/violet-kite/',
            'Violet Kite exploited CVE-2023-20269 in this fictional case.','2023-05-09',full=True,
            passages=['Violet Kite exploited CVE-2023-20269 in this fictional case.','Related: guidance for CVE-2026-142748 on another topic'])])
        self.assertEqual([c['value'] for c in ar.profile('Violet Kite')['cves']],['CVE-2023-20269'])


class ReaderScope(TestCase):
    """The reader keeps the narrowest part of a page that holds most of its paragraph text."""
    PARA='<p>Violet Kite operators phoned the help desk and asked for a password reset on a privileged account in this fixture. %d</p>'
    def page(self,body):return ('<html><head><title>Violet Kite</title></head><body>'+body+'</body></html>').encode()
    def read(self,body):return sources.parse_publication('https://unit42.paloaltonetworks.com/violet-kite/',self.page(body),'Unit 42')['passages']
    def test_teaser_cards_marked_article_do_not_hide_the_text(self):
        cards=''.join('<article class="card"><h3>Other post %d</h3><p>Short teaser text for another post that is not the article at all.</p></article>'%i for i in range(3))
        got=self.read('<main><div class="entry-content">'+''.join(self.PARA%i for i in range(12))+'</div>'+cards+'</main>')
        self.assertEqual(sum('help desk' in p for p in got),12)
    def test_text_outside_main_is_found(self):
        got=self.read('<main><p>Only a short site description lives inside the main element of this page.</p></main><div class="content-column">'+''.join(self.PARA%i for i in range(10))+'</div>')
        self.assertEqual(sum('help desk' in p for p in got),10)
    def test_layout_class_named_sidebar_cannot_remove_the_article(self):
        got=self.read('<main><div class="is-style-sidebar">'+''.join(self.PARA%i for i in range(10))+'</div></main>')
        self.assertEqual(len(got),10)
    def test_real_article_element_still_wins_and_real_sidebar_is_dropped(self):
        got=self.read('<article>'+''.join(self.PARA%i for i in range(10))+'</article><div class="sidebar"><p>Popular posts this week include several unrelated headlines and links.</p></div>')
        self.assertEqual(len(got),10)
