"""2.6 C1: indicator triage with VirusTotal. Disposable SQLite databases, invented indicators, simulated VirusTotal. No network."""
import tempfile
from pathlib import Path
import os
import json
import base64
import threading
from datetime import datetime, timedelta, timezone
import httpx
from unittest import TestCase
from unittest.mock import patch
from fastapi.testclient import TestClient

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, server, triage, logbook

TOPIC='Cedar Glass'
VT={'VIRUSTOTAL_API_KEY':'offline-vt'}
SHA='a'*64;SHA_LOW='b'*64;MD5='c'*32;SHA1='d'*40
IP='45.77.10.1';IP_FEED='45.77.10.2'
DOMAIN='cedar-glass-c2.com';URL='https://cedar-glass-c2.com/stage/a.php?id=1'

def ioc(v,ctx='Indicator table'):
    return ar.indicator(v,ctx)

def research(url,values,source='Cisco Talos'):
    return ar.document(source,TOPIC+' report',url,TOPIC+' intrusion indicators.','2026-01-10','Research',full=True,
                       passages=[TOPIC+' intrusion indicators.'],iocs=[ioc(v) for v in values])

def feed(values):
    return ar.document('ThreatFox',TOPIC,'https://threatfox.abuse.ch/ioc/1/',TOPIC+' feed record','2026-01-11','Feed',
                       subject=TOPIC,iocs=[ioc(v) for v in values])

def stats(malicious,**rest):
    return {'data':{'attributes':{'last_analysis_stats':dict(malicious=malicious,suspicious=rest.get('suspicious',0),
            harmless=rest.get('harmless',0),undetected=rest.get('undetected',30))}}}

def status_error(code,url='https://www.virustotal.com/api/v3/x'):
    req=httpx.Request('GET',url)
    return httpx.HTTPStatusError(str(code),request=req,response=httpx.Response(code,request=req))

class FakeVT:
    """Answers by the last path segment. A value missing from the table is a 404."""
    def __init__(self,table,errors=None,hook=None):
        self.table=table;self.errors=errors or {};self.calls=[];self.hook=hook
    def __call__(self,url,**kw):
        assert kw['headers']=={'x-apikey':'offline-vt'}
        assert 'json' not in kw and 'data' not in kw and 'files' not in kw
        ident=url.rsplit('/',1)[1];self.calls.append(url)
        if self.hook:self.hook(len(self.calls))
        if ident in self.errors:raise status_error(self.errors[ident],url)
        if ident not in self.table:raise status_error(404,url)
        return stats(self.table[ident])

def url_id(u):
    return base64.urlsafe_b64encode(u.encode()).decode().rstrip('=')

class Base(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token}
        self.sleeps=[]
        p=patch.object(triage.time,'sleep',side_effect=self.sleeps.append);p.start();self.addCleanup(p.stop)
        p=patch.dict(os.environ,VT);p.start();self.addCleanup(p.stop)
        triage.stop.clear()
        # The bundled reference research carries its own hashes. These tests use invented indicators only.
        with ar.connect() as db:db.execute('DELETE FROM docs')
        self.store(research('https://blog.talosintelligence.com/cedar/',[SHA,SHA_LOW,MD5,IP,DOMAIN,URL]),feed([IP_FEED,SHA1]))
    def store(self,*docs):
        with ar.connect() as db:ar.persist(db,list(docs))
    def rows(self):
        return {r['value']:r for r in self.client.get('/api/iocs').json()}
    def review(self,value,verdict):
        r=self.client.post('/api/review',json={'value':value,'mode':verdict},headers=self.headers)
        self.assertEqual(r.status_code,200)
    def run_job(self,fake,**body):
        with patch.object(triage,'fetch',fake):
            r=self.client.post('/api/triage',json=body,headers=self.headers)
            self.assertEqual(r.status_code,200,r.text)
            self.assertEqual((r.json()['running'],r.json()['job']),(True,'triage'))
            return self.wait()
    def wait(self):
        self.assertTrue(server.lock.acquire(timeout=10));server.lock.release()
        return self.client.get('/api/status').json()
    def age(self,value,days):
        with ar.connect() as db:
            db.execute('UPDATE triage SET checked=? WHERE value=?',
                       ((datetime.now(timezone.utc)-timedelta(days=days)).isoformat(timespec='seconds'),value))

class RuleTests(Base):
    def test_rules(self):
        fake=FakeVT({SHA:41,SHA_LOW:4,MD5:5,IP:9,IP_FEED:30,DOMAIN:12,url_id(URL):7,SHA1:0})
        done=self.run_job(fake)
        rows=self.rows()
        self.assertEqual((rows[SHA]['status'],rows[SHA]['auto']),('Approved',True))
        self.assertEqual((rows[MD5]['status'],rows[MD5]['auto']),('Approved',True))      # exactly the threshold
        self.assertEqual(rows[SHA_LOW]['status'],'Pending');self.assertNotIn('auto',rows[SHA_LOW])
        # Network indicators also need a recognized publisher citing them.
        self.assertEqual((rows[IP]['publishers'],rows[IP]['status'],rows[IP]['auto']),(1,'Approved',True))
        self.assertEqual((rows[DOMAIN]['status'],rows[URL]['status']),('Approved','Approved'))
        self.assertEqual((rows[IP_FEED]['publishers'],rows[IP_FEED]['status']),(0,'Pending'))
        # Triage never rejects, even a hash nobody flags.
        self.assertEqual(rows[SHA1]['status'],'Pending')
        self.assertEqual(rows[SHA]['vt'],dict(malicious=41,suspicious=0,harmless=0,undetected=30,
                                              checked=datetime.now(timezone.utc).date().isoformat(),found=True))
        t=done['triage']
        self.assertEqual((t['checked'],t['approved'],t['unknown'],t['left'],t['stopped']),(8,5,0,0,''))
        self.assertEqual(t['summary'],'8 checked · 5 approved · 0 unknown to VirusTotal · 0 left')
        self.assertEqual((done['running'],done['job'],done['subject']),(False,'triage',''))
        self.assertEqual(done['results'],[dict(name='VirusTotal triage',status='OK',count=8,added=5)])
        self.assertFalse(server.lock.locked())

    def test_identifiers_and_order(self):
        fake=FakeVT({})
        self.run_job(fake)
        paths={u.split('/api/v3/')[1].rsplit('/',1)[0]:u for u in fake.calls}
        self.assertEqual(set(paths),{'files','ip_addresses','domains','urls'})
        self.assertIn('https://www.virustotal.com/api/v3/urls/'+url_id(URL),fake.calls)
        self.assertNotIn('=',fake.calls[fake.calls.index('https://www.virustotal.com/api/v3/urls/'+url_id(URL))].rsplit('/',1)[1])
        self.assertIn('https://www.virustotal.com/api/v3/domains/'+DOMAIN,fake.calls)
        # Most-cited first: feed-only rows (no publisher) come last.
        self.assertEqual({c.rsplit('/',1)[1] for c in fake.calls[-2:]},{IP_FEED,SHA1})

    def test_unknown_and_reuse(self):
        fake=FakeVT({SHA:41})
        done=self.run_job(fake)
        self.assertEqual(done['triage']['unknown'],7)
        rows=self.rows()
        self.assertEqual((rows[IP]['vt']['found'],rows[IP]['vt']['malicious']),(False,0))
        self.assertEqual(rows[IP]['status'],'Pending')
        # Nothing is looked up again within 7 days: found or not.
        again=FakeVT({SHA:41});done=self.run_job(again)
        self.assertEqual(again.calls,[])
        self.assertEqual(done['triage']['summary'],'0 checked · 0 approved · 0 unknown to VirusTotal · 0 left')
        self.age(IP,8);self.age(SHA_LOW,6)
        later=FakeVT({IP:20});done=self.run_job(later)
        self.assertEqual([c.rsplit('/',1)[1] for c in later.calls],[IP])
        self.assertEqual(self.rows()[IP]['status'],'Approved')

class ManualTests(Base):
    def test_manual_decision_wins_before_triage(self):
        self.review(SHA,'Rejected');self.review(MD5,'Approved');self.review(IP,'Pending')
        fake=FakeVT({SHA:60,MD5:60,IP:60})
        self.run_job(fake)
        looked={c.rsplit('/',1)[1] for c in fake.calls}
        self.assertFalse(looked&{SHA,MD5,IP})
        rows=self.rows()
        self.assertEqual((rows[SHA]['status'],rows[MD5]['status'],rows[IP]['status']),('Rejected','Approved','Pending'))
        self.assertNotIn('auto',rows[MD5])
        self.assertIsNone(rows[SHA]['vt'])

    def test_user_reset_sticks(self):
        self.run_job(FakeVT({SHA:41,MD5:41}))
        self.assertTrue(self.rows()[SHA]['auto'])
        self.review(SHA,'Pending');self.review(MD5,'Rejected')
        rows=self.rows()
        self.assertEqual((rows[SHA]['status'],rows[MD5]['status']),('Pending','Rejected'))
        self.assertNotIn('auto',rows[SHA]);self.assertNotIn('auto',rows[MD5])
        self.assertEqual(rows[SHA]['vt']['malicious'],41)   # counts are still shown
        with ar.connect() as db:
            self.assertEqual(db.execute('SELECT auto FROM triage WHERE value=?',(SHA,)).fetchone()[0],0)
        # Stale results and a new run never re-approve what the user reset.
        self.age(SHA,30);self.age(MD5,30)
        fake=FakeVT({SHA:80,MD5:80});self.run_job(fake)
        self.assertFalse({c.rsplit('/',1)[1] for c in fake.calls}&{SHA,MD5})
        self.assertEqual((self.rows()[SHA]['status'],self.rows()[MD5]['status']),('Pending','Rejected'))

    def test_review_during_lookup_wins(self):
        # The user rejects the value while its lookup is in flight.
        def hook(n):
            with ar.connect() as db:db.execute('INSERT OR REPLACE INTO decisions VALUES(?,?,?)',(SHA,'Rejected',ar.now()))
        done=self.run_job(FakeVT({SHA:41},hook=hook),limit=1)
        self.assertEqual(done['triage']['approved'],0)
        self.assertEqual(self.rows()[SHA]['status'],'Rejected')

    def test_profile_export_overview_and_snapshot(self):
        self.run_job(FakeVT({SHA:41,IP:9}))
        p=self.client.get('/api/profile',params={'q':TOPIC}).json()
        rows={r['value']:r for r in p['iocs']}
        self.assertEqual((rows[SHA]['status'],rows[SHA]['auto'],rows[IP]['status']),('Approved',True,'Approved'))
        csv=self.client.get('/api/export').text
        self.assertIn(SHA,csv);self.assertIn(IP,csv);self.assertNotIn(MD5,csv)
        o=self.client.get('/api/overview').json()
        self.assertEqual(o['approved'],2)
        # 8 indicators: 2 auto-approved, 6 looked up (no new result needed for 7 days).
        self.assertEqual(o['triage'],dict(pending=0,auto=2,today=8,daily=450))
        self.age(MD5,9)
        self.assertEqual(self.client.get('/api/overview').json()['triage']['pending'],1)
        uid=self.client.post('/api/investigations',json={'q':TOPIC},headers=self.headers).json()['id']
        snap={r['value']:r for r in logbook.read(uid)['iocs']}
        self.assertEqual((snap[SHA]['status'],snap[SHA]['auto']),('Approved',True))

    def test_scoped_to_actor(self):
        other=ar.document('Cisco Talos','Other Group report','https://blog.talosintelligence.com/other/','Other Group intrusion.',
                          '2026-01-10','Research',full=True,passages=['Other Group intrusion.'],iocs=[ioc('e'*64)])
        self.store(other)
        fake=FakeVT({});done=self.run_job(fake,q=TOPIC)
        self.assertEqual(done['subject'],TOPIC)
        self.assertNotIn('e'*64,{c.rsplit('/',1)[1] for c in fake.calls})
        self.assertEqual(len(fake.calls),8)

class PublisherRuleTests(Base):
    """2.6.1: every kind, hashes included, needs a recognized publisher. SHA1 is cited only by a community feed."""
    def test_community_only_hash_stays_pending(self):
        done=self.run_job(FakeVT({SHA1:41}))
        row=self.rows()[SHA1]
        self.assertEqual((row['publishers'],row['status']),(0,'Pending'));self.assertNotIn('auto',row)
        self.assertEqual((row['vt']['malicious'],row['vt']['found']),(41,True))
        self.assertEqual(done['triage']['approved'],0)
        self.assertFalse(triage.qualifies('SHA-1',dict(found=True,malicious=41),0))
        with ar.connect() as db:
            self.assertEqual(db.execute('SELECT auto FROM triage WHERE value=?',(SHA1,)).fetchone()[0],0)

    def test_publisher_cited_hash_approved(self):
        self.run_job(FakeVT({SHA:41}))
        row=self.rows()[SHA]
        self.assertEqual((row['publishers'],row['status'],row['auto']),(1,'Approved',True))
        self.assertTrue(triage.qualifies('SHA-256',dict(found=True,malicious=5),1))

    def old_auto(self,value,malicious=41):
        # An approval stored by 2.6 under the old rule: hashes needed no publisher.
        with ar.connect() as db:
            db.execute('INSERT OR REPLACE INTO triage(value,stats,checked,auto) VALUES(?,?,?,1)',
                       (value,json.dumps(dict(malicious=malicious,suspicious=0,harmless=0,undetected=30,found=True)),ar.now()))

    def test_stored_old_auto_rechecked(self):
        self.old_auto(SHA1);self.old_auto(SHA)
        rows=self.rows()
        self.assertEqual(rows[SHA1]['status'],'Pending');self.assertNotIn('auto',rows[SHA1])
        self.assertEqual((rows[SHA1]['vt']['malicious'],rows[SHA1]['vt']['found']),(41,True))
        # A cited hash still qualifies. The stored row itself is kept.
        self.assertEqual((rows[SHA]['status'],rows[SHA]['auto']),('Approved',True))
        with ar.connect() as db:
            self.assertEqual(db.execute('SELECT auto FROM triage WHERE value=?',(SHA1,)).fetchone()[0],1)
        o=self.client.get('/api/overview').json()
        self.assertEqual(o['triage']['auto'],1)

    def test_manual_decisions_still_win(self):
        self.old_auto(SHA1);self.old_auto(SHA)
        self.review(SHA1,'Approved');self.review(SHA,'Pending')
        rows=self.rows()
        self.assertEqual((rows[SHA1]['status'],rows[SHA]['status']),('Approved','Pending'))
        self.assertNotIn('auto',rows[SHA1]);self.assertNotIn('auto',rows[SHA])
        self.review(SHA1,'Rejected')
        self.assertEqual(self.rows()[SHA1]['status'],'Rejected')

    def test_order_by_publisher_not_kind(self):
        rows=[dict(kind='SHA-256',value='f'*64,status='Pending',publishers=0,groups=0,sources=['a','b','c']),
              dict(kind='IPv4',value='45.77.10.9',status='Pending',publishers=1,groups=1,sources=['a']),
              dict(kind='MD5',value='9'*32,status='Pending',publishers=2,groups=2,sources=['a','b'])]
        self.assertEqual([r['value'] for r in triage.candidates(rows)],['9'*32,'45.77.10.9','f'*64])

class PacingTests(Base):
    def test_pacing_and_limit(self):
        fake=FakeVT({});done=self.run_job(fake,limit=3)
        self.assertEqual(len(fake.calls),3)
        self.assertEqual(sum(self.sleeps),2*triage.PACE)
        self.assertTrue(all(s<=1 for s in self.sleeps))
        self.assertEqual((done['triage']['checked'],done['triage']['left']),(3,5))
        self.assertEqual(done['triage']['summary'],'3 checked · 0 approved · 3 unknown to VirusTotal · 5 left')

    def test_stage_text(self):
        stages=[]
        def hook(n):stages.append(server.progress.get('stage'))
        self.run_job(FakeVT({},hook=hook),limit=2)
        self.assertEqual(stages,['VirusTotal · 1 of 2','VirusTotal · 2 of 2'])

    def test_daily_limit(self):
        today=datetime.now(timezone.utc).date().isoformat()
        with ar.connect() as db:
            db.execute("INSERT INTO state VALUES('vt-daily',?)",(json.dumps(dict(day=today,count=448)),))
        fake=FakeVT({});done=self.run_job(fake)
        self.assertEqual(len(fake.calls),2)
        self.assertEqual((done['triage']['stopped'],done['triage']['checked'],done['triage']['left']),('Daily limit reached',2,6))
        self.assertEqual(self.client.get('/api/overview').json()['triage']['today'],450)
        self.assertEqual(done['results'][0]['status'],'Daily limit reached')
        # Yesterday's count does not carry over.
        with ar.connect() as db:
            db.execute("UPDATE state SET v=? WHERE k='vt-daily'",(json.dumps(dict(day='2000-01-01',count=450)),))
        self.assertEqual(self.client.get('/api/overview').json()['triage']['today'],0)

    def test_stop_after_current_lookup(self):
        def hook(n):
            if n==2:server.stop_triage()
        fake=FakeVT({},hook=hook);done=self.run_job(fake)
        self.assertEqual(len(fake.calls),2)
        self.assertEqual((done['triage']['stopped'],done['triage']['checked']),('Stopped',2))
        self.assertFalse(server.lock.locked())
        # The next run starts fresh.
        fake=FakeVT({});done=self.run_job(fake)
        self.assertEqual((len(fake.calls),done['triage']['stopped']),(6,''))

    def test_stop_without_job(self):
        r=self.client.post('/api/triage/stop',headers=self.headers)
        self.assertEqual(r.status_code,200);self.assertFalse(r.json()['running'])
        self.assertFalse(triage.stop.is_set())

    def test_key_and_quota_stop(self):
        for code,why in ((401,'Check API key'),(403,'Access denied'),(429,'Rate limit or quota reached')):
            with self.subTest(code=code):
                fake=FakeVT({},errors={SHA:code,SHA_LOW:code,MD5:code,IP:code,DOMAIN:code,url_id(URL):code,IP_FEED:code,SHA1:code})
                done=self.run_job(fake)
                self.assertEqual(len(fake.calls),1)
                self.assertEqual((done['triage']['stopped'],done['triage']['checked'],done['triage']['left']),(why,0,8))
                self.assertFalse(server.lock.locked())

    def test_other_errors_skip_then_stop(self):
        fake=FakeVT({},errors={SHA:500});done=self.run_job(fake)
        self.assertEqual((len(fake.calls),done['triage']['checked'],done['triage']['stopped'],done['triage']['left']),(8,7,'',1))
        with ar.connect() as db:db.execute('DELETE FROM triage')
        everything={v:502 for v in (SHA,SHA_LOW,MD5,IP,DOMAIN,url_id(URL),IP_FEED,SHA1)}
        fake=FakeVT({},errors=everything);done=self.run_job(fake)
        # Three failures in a row: the provider is down, stop rather than spend the day's quota.
        self.assertEqual((len(fake.calls),done['triage']['stopped'],done['triage']['left']),(3,'HTTP 502',8))

    def test_failure_keeps_documented_shape(self):
        with patch.object(triage,'candidates',side_effect=RuntimeError('boom')):
            done=self.run_job(FakeVT({}))
        self.assertEqual(set(done['triage']),{'checked','approved','unknown','left','stopped','summary'})
        self.assertTrue(done['triage']['stopped'])
        self.assertFalse(server.lock.locked())

class EndpointTests(Base):
    def test_requires_key(self):
        with patch.dict(os.environ,{'VIRUSTOTAL_API_KEY':''}):
            r=self.client.post('/api/triage',json={},headers=self.headers)
        self.assertEqual(r.status_code,400);self.assertIn('VIRUSTOTAL_API_KEY',r.json()['detail'])
        self.assertFalse(server.lock.locked())

    def test_limit_bounds_and_unknown_actor(self):
        for n in (0,121):
            self.assertEqual(self.client.post('/api/triage',json={'limit':n},headers=self.headers).status_code,400)
        self.assertEqual(self.client.post('/api/triage',json={'q':'x'},headers=self.headers).status_code,400)

    def test_busy(self):
        self.assertTrue(server.lock.acquire(blocking=False))
        try:
            r=self.client.post('/api/triage',json={},headers=self.headers)
            self.assertEqual(r.status_code,409)
        finally:server.lock.release()

    def test_lookup_sends_value_only(self):
        seen={}
        def fake(url,**kw):
            seen.update(kw,url=url);return stats(1)
        with patch.object(triage,'fetch',fake):
            self.assertEqual(triage.lookup('SHA-256',SHA),dict(malicious=1,suspicious=0,harmless=0,undetected=30,found=True))
        self.assertEqual(seen['url'],'https://www.virustotal.com/api/v3/files/'+SHA)
        self.assertEqual(set(seen)-{'url'},{'headers','cap'})
