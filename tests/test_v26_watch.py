"""2.6 B2: watchlist of actors re-checked inside the daily collection.
Disposable SQLite databases; Brave, publishers and Kimi are simulated by patching their request functions. No network."""
import json
import os
import tempfile
from contextlib import ExitStack
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from fastapi.testclient import TestClient

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, server, logbook, discovery, sources as src, extract, ranking, watch, changes

KIMI={'AI_PROVIDER':'kimi','KIMI_API_KEY':'offline-model'}
NAMES=['Cedar Glass','Amber Reed','Birch Cobalt','Copper Lark','Dune Heron','Elm Quartz','Fern Opal','Garnet Moss','Hazel Pike','Iris Slate','Jade Wren']

def slug(name):return ar.normalized(name).replace(' ','-')
def article(name,url,title=None):
    line=name+' operators phoned the help desk and reset passwords before copying files with Rclone ('+url.rsplit('/',2)[-2]+').'
    return ar.document('Unit 42',title or name+' report',url,line,'2026-01-10','Research',full=True,passages=[line],sections=[''])
def ago(hours):return (datetime.now(timezone.utc)-timedelta(hours=hours)).isoformat(timespec='seconds')

class Base(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app);self.headers={'x-local-token':server.token}
        s=ExitStack();self.addCleanup(s.close)
        self.env=s.enter_context(patch.dict(os.environ,BRAVE_SEARCH_API_KEY='offline-key',OTX_API_KEY='',**KIMI))
        self.brave=[];self.reads=[];self.extractions=[];self.fresh={}
        s.enter_context(patch.object(src,'fetch',side_effect=self.offline))
        s.enter_context(patch.object(discovery.time,'sleep'));s.enter_context(patch.object(extract.time,'sleep'))
        for fn in ('malpedia','live_posts','posts','bibliography','feed','discover','fox','kev','feodo','attack','article'):
            s.enter_context(patch.object(src,fn,return_value=[]))
        s.enter_context(patch.object(src,'discovery_candidates',side_effect=self.candidates))
        s.enter_context(patch.object(src,'matched_article',side_effect=self.read))
        s.enter_context(patch.object(extract,'run',side_effect=self.extract))
        self.assess=s.enter_context(patch.object(ranking,'assess',return_value=[]))
        self.plan=s.enter_context(patch.object(ranking,'plan',return_value=[]))
        self.model=s.enter_context(patch.object(ranking,'fetch',side_effect=AssertionError('no direct model call expected')))
        s.enter_context(patch.object(extract,'fetch',side_effect=AssertionError('no direct model call expected')))
    # Simulated providers
    def offline(self,url,**kw):
        if 'api.search.brave.com' in url:
            self.brave.append(kw['params']['q']);return {'web':{'results':[]}}
        raise AssertionError('unexpected request '+url)
    def candidates(self,docs,names,reread=()):
        if not names:return []
        return list(self.fresh.get(ar.normalized(names[0]),[]))
    def read(self,row,budget):
        self.reads.append(row['url'])
        name=next(n for n in NAMES if slug(n) in row['url'])
        return article(name,row['url'])
    def extract(self,profile,limit,emit=None):
        self.extractions.append((profile['name'],limit))
        return dict(requested=limit,stored=limit,failed=0,items=0,returned=0,error='',errors={})
    # Helpers
    def actor(self,name):
        with ar.connect() as db:ar.persist(db,[article(name,'https://unit42.paloaltonetworks.com/'+slug(name)+'/')])
    def new_report(self,name,n=1):
        self.fresh[ar.normalized(name)]=['https://unit42.paloaltonetworks.com/'+slug(name)+'-%d-%d/'%(len(self.reads),i) for i in range(n)]
    def post(self,**body):return self.client.post('/api/watch',json=body,headers=self.headers)
    def add(self,name,**opts):
        r=self.post(q=name,on=True,**opts);self.assertEqual(r.status_code,200,r.text);return r.json()
    def history(self):
        with ar.connect() as db:return [dict(r) for r in db.execute('SELECT id,name,mode,status,queries,note FROM investigations ORDER BY id')]
    def mark(self,name,hours):
        with ar.connect() as db:db.execute('UPDATE watch SET checked=? WHERE name=?',(ago(hours),ar.normalized(name)))

class ListTests(Base):
    def test_add_remove_defaults_and_limit(self):
        for n in NAMES:self.actor(n)
        data=self.add('Cedar Glass')
        self.assertEqual(data['limit'],10)
        row,=data['items']
        self.assertEqual({k:row[k] for k in ('name','label','kimi','brave','checked','last')},
                         dict(name='cedar glass',label='Cedar Glass',kimi=True,brave=False,checked=None,last=None))
        self.assertTrue(datetime.fromisoformat(row['added']))
        with patch.dict(os.environ,KIMI_API_KEY=''):
            self.assertFalse(next(r for r in self.add('Amber Reed')['items'] if r['label']=='Amber Reed')['kimi'])
        # Switches are honoured and kept when omitted.
        self.add('Cedar Glass',brave=True)
        self.add('cedar  glass',kimi=False)
        row=next(r for r in watch.items() if r['label']=='Cedar Glass')
        self.assertEqual((row['kimi'],row['brave']),(False,True))
        for n in NAMES[2:10]:self.add(n)
        self.assertEqual([r['label'] for r in watch.items()],sorted(NAMES[:10]))
        r=self.post(q=NAMES[10],on=True)
        self.assertEqual((r.status_code,r.json()['detail']),(400,'Watchlist is limited to 10 actors'))
        self.assertEqual(self.post(q='Cedar Glass',on=True,brave=False).status_code,200)       # updating a watched actor is not an 11th
        self.assertEqual(self.post(q='Nobody Known',on=True).status_code,400)
        self.assertEqual(self.post(q='x',on=True).status_code,400)
        self.assertEqual(self.client.post('/api/watch',json={'q':'Cedar Glass'}).status_code,403)
        # Removal never deletes History.
        uid=logbook.start('Cedar Glass','local');logbook.finish(uid,server.profile('Cedar Glass'))
        data=self.post(q='Cedar Glass',on=False).json()
        self.assertNotIn('Cedar Glass',[r['label'] for r in data['items']])
        self.assertEqual(len(self.history()),1)
        self.assertEqual(self.add(NAMES[10])['items'][-1]['label'],'Jade Wren')
        self.assertEqual(self.client.get('/api/watch').json(),watch.listing())

    def test_profile_flag_and_removal_of_unresolvable(self):
        self.actor('Cedar Glass')
        self.assertFalse(self.client.get('/api/profile?q=Cedar Glass').json()['watched'])
        self.add('Cedar Glass')
        self.assertTrue(self.client.get('/api/profile?q=cedar glass').json()['watched'])
        with ar.connect() as db:
            db.execute("INSERT INTO watch VALUES('ghost name','Ghost Name',?,1,0,NULL,NULL)",(ar.now(),))
        self.assertEqual(len(self.post(q='Ghost Name',on=False).json()['items']),1)

class RecheckTests(Base):
    def test_baseline_unchanged_and_changed(self):
        self.actor('Cedar Glass');self.add('Cedar Glass')
        self.new_report('Cedar Glass')
        first,=watch.run()
        self.assertEqual((first['label'],first['summary'],first['total'],first['error']),('Cedar Glass','Baseline saved',0,''))
        h=self.history()
        self.assertEqual([(r['mode'],r['status'],r['name']) for r in h],[('watch','Saved','Cedar Glass')])
        self.assertEqual(first['history_id'],h[0]['id'])
        self.assertEqual((len(self.brave),self.extractions,self.assess.call_count),(0,[('Cedar Glass',4)],1))
        self.assertEqual(self.plan.call_count,0)
        # Checked within the last 20 hours: skipped.
        self.assertEqual(watch.run(),[])
        self.mark('Cedar Glass',19);self.assertEqual(watch.run(),[])
        # Nothing new: no History record, no stray rows, no Kimi.
        self.mark('Cedar Glass',21);self.fresh={}
        again,=watch.run()
        self.assertEqual((again['summary'],again['total'],again['history_id'],again['error']),('',0,None,''))
        self.assertEqual(len(self.history()),1)
        self.assertEqual((len(self.extractions),self.assess.call_count),(1,1))
        row=watch.items()[0]
        self.assertEqual(row['last'],dict(history_id=None,summary='',total=0,error=''))
        self.assertLess(datetime.now(timezone.utc)-datetime.fromisoformat(row['checked']),timedelta(minutes=1))
        # A new report: saved with mode watch and the comparison.
        self.mark('Cedar Glass',21);self.new_report('Cedar Glass')
        changed,=watch.run()
        self.assertEqual((changed['summary'],changed['total']),('1 new report',1))
        h=self.history()
        self.assertEqual((len(h),h[-1]['mode'],h[-1]['note'],h[-1]['id']),(2,'watch','1 new report',changed['history_id']))
        snap=logbook.read(changed['history_id'])
        self.assertEqual((snap['since']['id'],snap['since']['total']),(h[0]['id'],1))
        self.assertEqual(snap['snapshot']['mode'],'watch')
        self.assertLessEqual(snap['snapshot']['started'],snap['snapshot']['captured'])
        self.assertEqual(snap['discovery']['read_limit'],6)
        self.assertEqual(len(self.extractions),2)
        with ar.connect() as db:self.assertEqual(db.execute("SELECT COUNT(*) FROM investigations WHERE status!='Saved'").fetchone()[0],0)
        # Overview lists it; an old change drops out after 7 days.
        o=self.client.get('/api/overview').json()['watch_changes']
        self.assertEqual(o,[dict(label='Cedar Glass',summary='1 new report',total=1,history_id=changed['history_id'],checked=watch.items()[0]['checked'])])
        self.mark('Cedar Glass',24*8)
        self.assertEqual(self.client.get('/api/overview').json()['watch_changes'],[])

    def test_switches(self):
        for n in NAMES[:3]:self.actor(n)
        self.add('Cedar Glass',kimi=False,brave=False)
        self.add('Amber Reed',kimi=True,brave=True)
        self.add('Birch Cobalt',kimi=True,brave=False)
        for n in NAMES[:2]:self.new_report(n)              # Birch Cobalt finds nothing new
        out={r['label']:r for r in watch.run()}
        self.assertEqual(set(out),set(NAMES[:3]))
        self.assertEqual(self.extractions,[('Amber Reed',4)])
        self.assertEqual(self.assess.call_count,1)
        self.assertTrue(1<=len(self.brave)<=3)
        self.assertTrue(all('Amber Reed' in q for q in self.brave),self.brave)
        rows={r['name']:r for r in self.history()}
        self.assertEqual(rows['Amber Reed']['queries'],len(self.brave))
        self.assertEqual(rows['Cedar Glass']['queries'],0)
        self.assertLessEqual(len([u for u in self.reads if 'amber' in u]),6)
        trace=logbook.read(out['Cedar Glass']['history_id'])['discovery']
        self.assertEqual((trace['extraction'],trace['assessment']),('Off','Off'))
        self.assertEqual(trace['providers'][0],dict(name='Brave Search',status='Off',count=0,added=0))
        trace=logbook.read(out['Birch Cobalt']['history_id'])['discovery']
        self.assertEqual(trace['extraction'],'Skipped · no new reports')
        # Kimi switched on but not configured: no model calls at all.
        with patch.dict(os.environ,KIMI_API_KEY=''):
            for n in NAMES[:3]:self.mark(n,21);self.new_report(n)
            watch.run()
        self.assertEqual((len(self.extractions),self.assess.call_count),(1,1))

    def test_reads_capped(self):
        self.actor('Cedar Glass');self.add('Cedar Glass')
        self.new_report('Cedar Glass',10)
        watch.run()
        self.assertEqual(len(self.reads),6)

    def test_kimi_ceiling(self):
        for n in NAMES[:8]:self.actor(n);self.add(n);self.new_report(n)
        out=watch.run()
        self.assertEqual(len(out),8)
        used=sum(limit for _,limit in self.extractions)+self.assess.call_count
        self.assertLessEqual(used,30)
        self.assertEqual([limit for _,limit in self.extractions],[4]*6)
        self.assertTrue(all(limit<=4 for _,limit in self.extractions))
        off=[r for r in out if r.get('note')]
        self.assertTrue(off)
        self.assertEqual({r['note'] for r in off},{watch.CAPPED})
        for r in off:self.assertEqual(r['error'],'')
        self.assertTrue(all(r['history_id'] for r in out))
        self.assertEqual(json.loads(json.dumps(watch.items()[-1]['last'])).get('note'),watch.CAPPED)

    def test_ceiling_counts_every_request(self):
        with patch.object(extract,'run',side_effect=lambda p,limit,emit=None:self.extract(p,limit) and dict(requested=limit,stored=0,failed=limit,items=0,returned=0,error='Timeout',errors={'Timeout':limit})):
            for n in NAMES[:3]:self.actor(n);self.add(n);self.new_report(n)
            with patch.object(watch,'CEILING',7),patch.object(watch,'EXTRACT',4):out=watch.run()
        # 4 extraction requests + 1 assessment; then 2 left: 1 extraction + 1 assessment; then nothing.
        self.assertEqual([limit for _,limit in self.extractions],[4,1])
        self.assertEqual(self.assess.call_count,2)
        self.assertEqual([bool(r.get('note')) for r in out],[False,False,True])

    def test_one_actor_failing_and_unresolvable(self):
        for n in NAMES[:3]:self.actor(n);self.add(n);self.new_report(n)
        with ar.connect() as db:
            db.execute("INSERT INTO watch VALUES('ghost name','Ghost Name',?,1,0,NULL,NULL)",(ar.now(),))
        real=discovery.investigate
        def flaky(q,*a,**k):
            if q=='Amber Reed':raise RuntimeError('private detail')
            return real(q,*a,**k)
        with patch.object(discovery,'investigate',side_effect=flaky):out={r['label']:r for r in watch.run()}
        self.assertEqual(out['Amber Reed']['error'],'Unexpected format or unavailable')
        self.assertEqual(out['Ghost Name']['error'],watch.GONE)
        self.assertNotIn('private',json.dumps(out))
        self.assertTrue(out['Birch Cobalt']['history_id'] and out['Cedar Glass']['history_id'])
        items={r['label']:r for r in watch.items()}
        self.assertEqual(items['Ghost Name']['last']['error'],watch.GONE)
        self.assertTrue(items['Ghost Name']['checked'])
        self.assertEqual(sorted(r['name'] for r in self.history()),['Birch Cobalt','Cedar Glass'])
        with ar.connect() as db:self.assertEqual(db.execute("SELECT COUNT(*) FROM investigations WHERE status!='Saved'").fetchone()[0],0)

    def test_failed_save_leaves_no_row(self):
        self.actor('Cedar Glass');self.add('Cedar Glass');self.new_report('Cedar Glass')
        with patch.object(logbook,'finish',side_effect=OSError('disk')):out,=watch.run()
        self.assertEqual((out['history_id'],out['error']),(None,'Connection or TLS failure'))
        self.assertEqual(self.history(),[])

class CollectTests(Base):
    def test_daily_job(self):
        for n in NAMES[:2]:self.actor(n);self.add(n);self.new_report(n)
        stages=[]
        real=watch.recheck
        def spy(row,left):
            stages.append(server.progress.get('stage'));return real(row,left)
        server.progress={'running':True,'job':'collect','results':[]}
        self.assertTrue(server.lock.acquire(blocking=False))
        with patch.object(watch,'recheck',side_effect=spy):server.work('','daily')
        self.assertFalse(server.lock.locked())
        p=server.progress
        self.assertEqual((p['running'],p['job']),(False,'collect'))
        self.assertEqual(stages,['Watchlist · Amber Reed · 1 of 2','Watchlist · Cedar Glass · 2 of 2'])
        self.assertEqual([set(w) for w in p['watch']],[{'label','summary','total','history_id','error'}]*2)
        self.assertEqual([w['label'] for w in p['watch']],['Amber Reed','Cedar Glass'])
        self.assertTrue(all(w['history_id'] for w in p['watch']))
        self.assertTrue(any(r['topic']=='Daily' for r in self.client.get('/api/overview').json()['runs']))
        # Again within 20 hours: nothing re-checked, an empty list.
        self.assertTrue(server.lock.acquire(blocking=False));server.work('','daily')
        self.assertEqual(server.progress['watch'],[])
        # Other collections carry an empty list and never re-check.
        self.mark('Cedar Glass',21)
        self.assertTrue(server.lock.acquire(blocking=False));server.work('Cedar Glass','actor')
        self.assertEqual(server.progress['watch'],[])
        # A failure of the whole watchlist step is reported, not raised.
        self.assertTrue(server.lock.acquire(blocking=False))
        with patch.object(watch,'run',side_effect=RuntimeError('x')):server.work('','daily')
        self.assertIn('Watchlist',[r['name'] for r in server.progress['results']])
        self.assertFalse(server.lock.locked())
        server.progress={'running':False,'results':[]}

    def test_existing_callers_unchanged(self):
        """Without `recheck` investigate keeps its budgets and Kimi behaviour."""
        self.actor('Cedar Glass');self.new_report('Cedar Glass',12)
        rows=discovery.investigate('Cedar Glass','standard',True,lambda t,r:None)
        self.assertEqual(len(self.reads),12)        # every candidate, beyond the re-check cap of 6
        self.assertEqual(self.extractions,[('Cedar Glass',8)])
        self.assertEqual(self.plan.call_count,1)
        self.assertIn('Brave Search',[r['name'] for r in rows])
        self.assertTrue(self.brave)
