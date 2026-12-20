"""2.6 B1: what changed between two profiles of one subject, the /api/changes endpoint and the History "since" note.
Disposable SQLite databases and invented profiles. Real exported snapshots only when present. No network."""
import copy
import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from unittest import TestCase, skipUnless
from fastapi.testclient import TestClient

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, server, logbook, changes

TOPIC='Cedar Glass'
SS=Path('/home/claude/runs/ss.json');SS7=Path('/home/claude/runs2/ss7.json');SS8=Path('/home/claude/runs2/ss8.json')
KEYS=['reports','names','techniques','tools','malware','platforms','sectors','countries','activity','cves','indicators','judgments']

def entry(label,confidence='Moderate',docs=('d1',),**extra):
    return dict(label=label,docs=list(docs),groups=1,confidence=confidence,basis='1 source group, Established research',support=[],**extra)

def doc(uid,url,title='Cedar Glass report',source='Unit 42',**extra):
    return dict(dict(id=uid,url=url,title=title,source=source,date='2026-01-10',category='Research',full=True),**extra)

def base():
    return dict(name=TOPIC,created='2026-01-01T00:00:00+00:00',aliases=['Paper Finch'],
                name_links=[dict(name='Frost Peak',docs=['d1'],expand=True),dict(name='Lead Only',docs=['d1'],expand=False)],
                docs=[doc('d1','https://unit42.paloaltonetworks.com/cedar/'),
                      doc('d2','https://blog.talosintelligence.com/cedar',source='Cisco Talos',title='Talos on Cedar Glass'),
                      doc('m1','https://example.org/mention',mention_only=True),
                      dict(id='h1',url='https://example.org/headline',title='Headline',source='X',category='Headline')],
                intel=dict(status='ready',
                           techniques=[entry('Phishing','High',id='T1566',tactics=[]),entry('Valid Accounts','Low',id='T1078',tactics=[])],
                           tools=[entry('Rclone',aliases=['rclone.exe']),entry('VMware vSphere')],
                           malware=[entry('ALPHV',aliases=['BlackCat'])],platforms=[],
                           sectors=[entry('Retail')],countries=[entry('United Kingdom')],motivations=[],
                           activity=[dict(date='2025-03',label='Called help desks',docs=['d1'],support=[])]),
                cves=[dict(value='CVE-2021-35464',docs=['d1']),dict(value='CVE-2015-2291',docs=['d2'],kev={'vulnerabilityName':'Intel driver'})],
                iocs=[dict(kind='SHA-256',value='a'*64,status='Pending',publishers=1,sources=['d1']),
                      dict(kind='Domain',value='cedar.example.net',status='Pending',publishers=1,sources=['d2'])],
                ai=[dict(text='Cedar Glass phones help desks.',doc='d1',support=[]),dict(text='It steals data.',doc='d2',support=[])])

def section(d,key):return next(s for s in d['sections'] if s['key']==key)
def labels(d,key,part='added'):return [i['label'] for i in section(d,key)[part]]

class DiffTests(TestCase):
    def test_shape_and_identity(self):
        p=base()
        d=changes.diff(p,copy.deepcopy(p))
        self.assertEqual([s['key'] for s in d['sections']],KEYS)
        self.assertEqual((d['total'],d['summary'],d['subject']),(0,'',TOPIC))
        self.assertEqual(d['from'],dict(id=None,captured=p['created']))
        for s in d['sections']:self.assertEqual((s['added'],s['removed'],s['changed']),([],[],[]))
        snap=dict(p,snapshot=dict(id=4,captured='2026-02-01T00:00:00+00:00'))
        self.assertEqual(changes.diff(snap,p)['from'],dict(id=4,captured='2026-02-01T00:00:00+00:00'))
        self.assertEqual(section(d,'reports')['label'],'Reports');self.assertEqual(section(d,'cves')['label'],'CVEs')

    def test_reports(self):
        old=base();new=base()
        new['docs'][1]['url']='https://blog.talosintelligence.com/cedar/'          # trailing slash only: same report
        new['docs'][0]['url']='https://www.unit42.paloaltonetworks.com/cedar'      # www and slash: same report
        new['docs'].append(doc('d3','https://www.crowdstrike.com/blog/cedar-new/',source='CrowdStrike',title='New Cedar Glass',archived='2026-12-15'))
        new['docs'].append(doc('m2','https://example.org/other-mention',mention_only=True))
        new['docs'].append(dict(id='h2',url='https://example.org/h2',title='Headline 2',source='X',category='Headline'))
        d=changes.diff(old,new)
        self.assertEqual(section(d,'reports')['added'],[dict(label='CrowdStrike · New Cedar Glass',detail='2026-01-10 · archived copy',ref='d3')])
        self.assertEqual(section(d,'reports')['removed'],[])
        self.assertEqual((d['total'],d['summary']),(1,'1 new report'))
        d=changes.diff(new,old)
        self.assertEqual(labels(d,'reports','removed'),['CrowdStrike · New Cedar Glass'])
        self.assertEqual(d['summary'],'1 removed')

    def test_also_matches_other_addresses(self):
        old=base();new=base()
        # The same article kept under another address; the earlier address is in `also`, and the id differs.
        new['docs'][0]=doc('z9','https://unit42.paloaltonetworks.com/cedar-glass-2026/',also=['https://unit42.paloaltonetworks.com/cedar/'])
        self.assertEqual(changes.diff(old,new)['total'],0)
        self.assertEqual(changes.diff(new,old)['total'],0)
        # Two stored copies on the old side merged into one on the new side: nothing removed.
        old['docs'].insert(1,doc('d1b','https://unit42.paloaltonetworks.com/cedar-glass-2026'))
        self.assertEqual(changes.diff(old,new)['total'],0)

    def test_names(self):
        old=base();new=base()
        new['aliases'].append('UNC9999');new['name_links'][1]['expand']=True;new['name_links'][0]['expand']=False
        d=changes.diff(old,new)
        self.assertEqual(section(d,'names')['added'],[dict(label='UNC9999',detail='Associated name',ref=''),dict(label='Lead Only',detail='Reported alias',ref='d1')])
        self.assertEqual(labels(d,'names','removed'),['Frost Peak'])

    def test_intel_entries(self):
        old=base();new=base()
        t=new['intel']['techniques']
        t[0]['confidence']='Moderate';t[1]['confidence']='High';t[1]['basis']='2 independent source groups, including Authoritative'
        t+= [entry('Exfiltration Over Web Service','Catalog',id='T1567',tactics=[]),entry('Data Encrypted for Impact','High',id='T1486',tactics=[]),
             entry('Remote Access Software','Low',id='T1219',tactics=[])]
        new['intel']['tools'][0]=entry('rclone.exe',aliases=['Rclone'])        # spelled differently, same tool
        new['intel']['tools'].append(entry('AnyDesk','Low'))
        new['intel']['malware'][0]=entry('BlackCat',aliases=['ALPHV','ALPHV/BlackCat'])
        new['intel']['sectors']=[]
        new['intel']['countries'].append(entry('Canada','High'))
        d=changes.diff(old,new)
        tech=section(d,'techniques')
        self.assertEqual([i['label'] for i in tech['added']],['T1486 · Data Encrypted for Impact','T1219 · Remote Access Software','T1567 · Exfiltration Over Web Service'])
        self.assertEqual(tech['added'][0]['detail'],'High · 1 source group, Established research')
        self.assertEqual(tech['changed'],[dict(label='T1566 · Phishing',**{'from':'High'},to='Moderate',detail='now 1 source group, Established research'),
                                          dict(label='T1078 · Valid Accounts',**{'from':'Low'},to='High',detail='now 2 independent source groups, including Authoritative')])
        self.assertEqual(labels(d,'tools'),['AnyDesk']);self.assertEqual(section(d,'tools')['removed'],[])
        self.assertEqual(section(d,'malware')['added']+section(d,'malware')['removed'],[])
        self.assertEqual(labels(d,'sectors','removed'),['Retail'])
        self.assertEqual(labels(d,'countries'),['Canada'])
        self.assertEqual(d['summary'],'3 new techniques · 1 stronger · 1 weaker · 1 new tool · 1 new country')
        self.assertEqual(d['total'],3+2+1+1+1)

    def test_moves_between_tools_and_platforms(self):
        old=base();new=base()
        new['intel']['tools']=[new['intel']['tools'][0]]
        new['intel']['platforms']=[entry('VMware vSphere')]
        d=changes.diff(old,new)
        self.assertEqual(section(d,'tools')['removed'],[])
        self.assertEqual(section(d,'platforms')['added'][0]['detail'],'Moderate · 1 source group, Established research · was listed under Tools')
        self.assertEqual(d['total'],1)

    def test_activity_cves_indicators_judgments(self):
        old=base();new=base()
        new['intel']['activity']=[dict(date='2025-03',label='Called  help desks',docs=['d1']),dict(date='2026-01',label='Hit airlines',docs=['d2','d1'])]
        new['cves'][0]['kev']={'vulnerabilityName':'ForgeRock AM'}
        new['cves'].append(dict(value='CVE-2024-1111',docs=['d2']))
        new['iocs'][0]['status']='Approved'
        new['iocs'].append(dict(kind='IPv4',value='203.0.113.9',status='Pending',publishers=2,sources=['d2']))
        new['ai']=[dict(text='Cedar Glass  phones help desks.',doc='d1'),dict(text='It encrypts hypervisors.',doc='d2')]
        d=changes.diff(old,new)
        self.assertEqual(section(d,'activity')['added'],[dict(label='2026-01 · Hit airlines',detail='2 reports',ref='d2')])
        self.assertEqual(section(d,'cves')['added'],[dict(label='CVE-2024-1111',detail='Not in KEV',ref='d2')])
        self.assertEqual(section(d,'cves')['changed'],[dict(label='CVE-2021-35464',**{'from':'Not in KEV'},to='Known exploited (CISA KEV)',detail='')])
        self.assertEqual(section(d,'indicators')['added'],[dict(label='IPv4 · 203.0.113.9',detail='Pending · 2 publishers',ref='d2')])
        self.assertEqual(section(d,'indicators')['changed'],[dict(label='SHA-256 · '+'a'*64,**{'from':'Pending'},to='Approved',detail='')])
        self.assertEqual(labels(d,'judgments'),['It encrypts hypervisors.']);self.assertEqual(labels(d,'judgments','removed'),['It steals data.'])
        self.assertEqual(section(d,'judgments')['changed'],[])
        self.assertEqual(d['total'],1+2+2+2)
        self.assertEqual(d['summary'],'1 new CVE · 1 new indicator · 1 new activity entry · 1 new judgment · 1 now in KEV')

    def test_indicator_cap(self):
        old=base();new=base()
        new['iocs']+=[dict(kind='SHA-256',value='%064x'%i,status='Pending',publishers=1,sources=['d1']) for i in range(1,258)]
        d=changes.diff(old,new)
        added=section(d,'indicators')['added']
        self.assertEqual(len(added),201)
        self.assertEqual(added[-1],dict(label='+57 more',detail='257',ref=''))
        self.assertEqual(d['total'],257)
        self.assertEqual(d['summary'],'257 new indicators')

    def test_old_and_odd_payloads(self):
        new=base()
        v24={k:v for k,v in base().items() if k not in ('intel','cves','ai','name_links')}     # 2.4 snapshot
        d=changes.diff(v24,new)
        self.assertEqual(labels(d,'techniques'),['T1566 · Phishing','T1078 · Valid Accounts'])
        self.assertEqual(d['summary'],'2 new techniques · 2 new tools · 1 new malware · 2 new CVEs · 1 new activity entry')
        for odd in ({},None,[],{'docs':None,'intel':[],'iocs':'x','ai':[1,None],'cves':[{'value':None}],'aliases':[None,3],'snapshot':'x'},
                    {'intel':{'techniques':[{'label':'no id'},'x',None],'tools':[{}],'activity':[{}]},'docs':[{'category':'Research'},{'url':5,'category':'Research'}]}):
            changes.diff(odd,new);changes.diff(new,odd);changes.diff(odd,odd)
        self.assertEqual(changes.diff({},{})['total'],0)
        self.assertEqual(changes.diff(None,new)['to']['captured'],new['created'])

    def test_summary_limit(self):
        old={'name':TOPIC};new=base()
        d=changes.diff(old,new)
        self.assertEqual(d['summary'].count(' · '),4)
        self.assertTrue(d['summary'].startswith('2 new reports · 2 new techniques · 2 new tools'))

    @skipUnless(SS.exists() and SS7.exists() and SS8.exists(),'real exports not available')
    def test_real_exports(self):
        load=lambda f:json.loads(f.read_text(encoding='utf8'))
        ss,ss7,ss8=load(SS),load(SS7),load(SS8)
        t=time.monotonic()
        far=changes.diff(ss,ss8);near=changes.diff(ss7,ss8);same=changes.diff(ss8,copy.deepcopy(ss8))
        self.assertLess(time.monotonic()-t,2)
        self.assertEqual((same['total'],same['summary']),(0,''))
        self.assertEqual((far['from']['id'],far['to']['id']),(4,8))
        self.assertGreaterEqual(len(section(far,'techniques')['added']),15)
        self.assertGreaterEqual(len(section(far,'tools')['added']),15)
        self.assertGreaterEqual(len(section(far,'techniques')['changed']),3)
        self.assertIn('stronger',far['summary']);self.assertTrue(far['summary'].startswith('11 new reports · '))
        # Quoted findings lead; catalog-only entries come last.
        for key in ('techniques','tools','malware'):
            order=[i['detail'].split(' · ')[0] for i in section(far,key)['added']]
            self.assertEqual(order,sorted(order,key=lambda c:['High','Moderate','Low','Catalog'].index(c)))
        self.assertLess(near['total'],far['total'])
        self.assertEqual(section(near,'reports')['removed'],[])            # merged duplicate is not "removed"
        self.assertEqual(section(near,'tools')['removed'],[])              # moved to platforms in 2.5.2
        self.assertTrue(near['summary'].startswith('4 new reports'))
        self.assertLessEqual(near['summary'].count(' · '),4)

class Store(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
    def store(self,*docs):
        with ar.connect() as db:ar.persist(db,list(docs))
    def article(self,url,line,title=TOPIC+' report',source='Unit 42'):
        return ar.document(source,title,url,line,'2026-01-10','Research',full=True,passages=[line],sections=[''])
    def save(self,mode='local',q=TOPIC):
        uid=logbook.start(q,mode);self.assertTrue(logbook.finish(uid,server.profile(q)));return uid

class HistoryTests(Store):
    def test_since_and_note(self):
        self.store(self.article('https://unit42.paloaltonetworks.com/cedar/','Cedar Glass used Rclone in 2026.'))
        first=self.save()
        self.assertNotIn('since',logbook.read(first))
        self.assertNotIn('since',logbook.entries()[0])
        same=self.save()
        snap=logbook.read(same)
        self.assertEqual(snap['since'],dict(id=first,captured=logbook.read(first)['snapshot']['captured'],summary='',total=0))
        self.store(self.article('https://blog.talosintelligence.com/cedar/','Cedar Glass phoned help desks.',source='Cisco Talos'))
        later=self.save('quick')
        self.assertEqual((logbook.read(later)['since']['id'],logbook.read(later)['since']['summary']),(same,'1 new report'))
        rows={r['id']:r for r in self.client.get('/api/investigations').json()}
        self.assertEqual((rows[later]['since'],rows[same]['since']),('1 new report',''))
        self.assertNotIn('since',rows[first])
        # Only Saved records are compared, and only records of the same subject.
        with ar.connect() as db:db.execute("UPDATE investigations SET status='Interrupted' WHERE id=?",(later,))
        self.store(self.article('https://unit42.paloaltonetworks.com/violet/','Violet Kite exploited a VPN.',title='Violet Kite report'))
        other=self.save(q='Violet Kite')
        self.assertNotIn('since',logbook.read(other))
        self.assertEqual(logbook.read(self.save())['since']['id'],same)

    def test_save_survives_a_failing_comparison(self):
        self.store(self.article('https://unit42.paloaltonetworks.com/cedar/','Cedar Glass used Rclone in 2026.'))
        self.save()
        from unittest.mock import patch
        with patch.object(changes,'diff',side_effect=RuntimeError('x')):uid=self.save()
        self.assertNotIn('since',logbook.read(uid))
        self.assertEqual(logbook.entries()[0]['status'],'Saved')

    def test_guarded_column(self):
        path=Path(tmp.name)/'old-schema.db'
        db=sqlite3.connect(path)
        db.execute('''CREATE TABLE investigations(id INTEGER PRIMARY KEY, query TEXT NOT NULL, name TEXT NOT NULL, mode TEXT NOT NULL,
            started TEXT NOT NULL, finished TEXT, status TEXT NOT NULL, documents INTEGER DEFAULT 0, indicators INTEGER DEFAULT 0,
            has_ai INTEGER DEFAULT 0, queries INTEGER DEFAULT 0, payload BLOB, checkpoint BLOB, legacy TEXT UNIQUE)''')
        db.execute("INSERT INTO investigations(query,name,mode,started,finished,status,payload) VALUES('x','x','local','2026-01-01','2026-01-01','Saved',?)",
                   (logbook.pack(dict(name='x')),))
        db.commit();db.close()
        config.DB=path
        ar.setup();ar.setup()
        with ar.connect() as db:
            self.assertIn('note',[r[1] for r in db.execute('PRAGMA table_info(investigations)')])
            self.assertIsNone(db.execute('SELECT note FROM investigations').fetchone()[0])
        self.assertNotIn('since',logbook.entries()[0])

class EndpointTests(Store):
    def test_two_records(self):
        self.store(self.article('https://unit42.paloaltonetworks.com/cedar/','Cedar Glass used Rclone in 2026.'))
        a=self.save()
        self.store(self.article('https://blog.talosintelligence.com/cedar/','Cedar Glass phoned help desks.',source='Cisco Talos'))
        b=self.save()
        for x,y in ((a,b),(b,a)):
            d=self.client.get(f'/api/changes?a={x}&b={y}').json()
            self.assertEqual((d['from']['id'],d['to']['id'],d['total'],d['summary']),(a,b,1,'1 new report'))
        self.assertEqual(self.client.get(f'/api/changes?a={a}&b={a}').json()['total'],0)
        for bad in (f'a={a}',f'b={b}','a=x&b=1','a=-1&b=2',f'a={a}&b=1.5','a=&b=','',f'a={a}&b={"9"*20}'):
            self.assertEqual(self.client.get('/api/changes?'+bad).status_code,400,bad)
        self.assertEqual(self.client.get(f'/api/changes?a={a}&b=999').status_code,404)
        running=logbook.start(TOPIC,'quick')
        self.assertEqual(self.client.get(f'/api/changes?a={a}&b={running}').status_code,404)
        self.store(self.article('https://unit42.paloaltonetworks.com/violet/','Violet Kite exploited a VPN.',title='Violet Kite report'))
        other=self.save(q='Violet Kite')
        self.assertEqual(self.client.get(f'/api/changes?a={a}&b={other}').status_code,400)

    def test_old_payload_never_500(self):
        self.store(self.article('https://unit42.paloaltonetworks.com/cedar/','Cedar Glass used Rclone in 2026.'))
        a=self.save()
        with ar.connect() as db:
            b=db.execute("INSERT INTO investigations(query,name,mode,started,finished,status,payload) VALUES(?,?,'standard',?,?,'Saved',?)",
                         (TOPIC,TOPIC,'2025-01-01T00:00:00+00:00','2025-01-01T00:00:00+00:00',logbook.pack(dict(name=TOPIC,docs=[],iocs=[])))).lastrowid
            c=db.execute("INSERT INTO investigations(query,name,mode,started,finished,status,payload) VALUES(?,?,'standard',?,?,'Saved',?)",
                         (TOPIC,TOPIC,'2025-01-02','2025-01-02',b'not zlib')).lastrowid
        d=self.client.get(f'/api/changes?a={a}&b={b}').json()
        self.assertEqual((d['from']['id'],d['to']['id']),(None,a))      # the 2.4 payload has no snapshot block; it is the older one
        self.assertEqual(self.client.get(f'/api/changes?a={a}&b={c}').status_code,404)

    def test_live(self):
        self.assertEqual(self.client.get('/api/changes?q=x').status_code,400)
        self.store(self.article('https://unit42.paloaltonetworks.com/cedar/','Cedar Glass used Rclone in 2026.'))
        d=self.client.get('/api/changes?q='+TOPIC).json()
        self.assertEqual((d['total'],d['summary'],d['from'],d['to']['id']),(0,'',None,None))
        self.assertEqual([s['key'] for s in d['sections']],KEYS)
        uid=self.save()
        self.assertEqual(self.client.get('/api/changes?q='+TOPIC).json()['total'],0)
        self.store(self.article('https://blog.talosintelligence.com/cedar/','Cedar Glass phoned help desks.',source='Cisco Talos'))
        d=self.client.get('/api/changes?q=cedar  glass').json()
        self.assertEqual((d['from']['id'],d['to']['id'],d['summary']),(uid,None,'1 new report'))
