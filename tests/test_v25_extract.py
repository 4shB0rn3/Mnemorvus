"""Structured extraction with disposable SQLite databases, invented excerpts and simulated Kimi replies."""
import tempfile
from pathlib import Path
import os
import json
import httpx
from unittest import TestCase
from unittest.mock import patch
from contextlib import ExitStack
from fastapi.testclient import TestClient

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, discovery, server, logbook, sources, ranking, extract

TOPIC='Cedar Glass'
KIMI={'AI_PROVIDER':'kimi','KIMI_API_KEY':'offline-model'}
CATALOG={'T1566':dict(name='Phishing',tactics=['Initial Access']),
         'T1566.004':dict(name='Spearphishing Voice',tactics=['Initial Access']),
         'T1059':dict(name='Command and Scripting Interpreter',tactics=['Execution'])}
TEXT='\n'.join(['Cedar Glass report',
    'Cedar Glass operators called staff while posing as IT support in March 2025.',
    'Cedar Glass used Rclone to copy files and deployed BlackCat against a law firm.',
    'The group targeted organizations in the U.S. and the United Kingdom for financial gain.'])

def reply(items):
    return {'choices':[{'message':{'content':'```json\n'+json.dumps(items)+'\n```'}}]}

def article(source,url,line,title=TOPIC+' report',date='2026-01-10',**extra):
    return ar.document(source,title,url,line,date,'Research',full=True,passages=[line],**extra)

class ExtractTests(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token}
        p=patch.object(extract.time,'sleep');p.start();self.addCleanup(p.stop)
        # Most tests exercise a database with no catalog. The shipped technique list has its own test.
        self.shipped=extract.BUNDLED
        p=patch.object(extract,'BUNDLED',Path(tmp.name)/'absent.json');p.start();self.addCleanup(p.stop)
    def store(self,*docs):
        with ar.connect() as db:ar.persist(db,list(docs))
    def sent(self,mock):
        return [json.loads(c.kwargs['json']['messages'][1]['content'])['text'] for c in mock.call_args_list]

    def test_validate(self):
        q1='Cedar Glass operators called staff while posing as IT support in March 2025.'
        q2='Cedar Glass used Rclone to copy files and deployed BlackCat against a law firm.'
        q3='The group targeted organizations in the U.S. and the United Kingdom for financial gain.'
        good=[dict(kind='technique',id='T1566.004',label='spearphishing voice',quote=q1),
              dict(kind='technique',id='T1566',label='Phishing',quote=q1),
              dict(kind='tool',label='Rclone',quote=q2),dict(kind='malware',label='BlackCat',quote=q2),
              dict(kind='sector',label='Legal',quote=q2),dict(kind='country',label='United States',quote=q3),
              dict(kind='country',label='United Kingdom',quote=q3),dict(kind='motivation',label='Financial gain',quote=q3),
              dict(kind='activity',label='Called staff while posing as IT support',date='2025-03',quote=q1)]
        bad=[dict(kind='tool',label='Rclone',quote='Cedar Glass used Rclone to copy all files'),          # paraphrased
             dict(kind='technique',id='T1999',label='Phishing',quote=q1),                                  # unknown id
             dict(kind='technique',id='T1059',label='Spearphishing Voice',quote=q1),                       # wrong name
             dict(kind='technique',id='1566',label='Phishing',quote=q1),
             dict(kind='tool',label='Mimikatz',quote=q2),                                                  # not in quote
             dict(kind='sector',label='Law firms',quote=q2),                                               # outside list
             dict(kind='malware',label='evil.example.com',quote=q2),dict(kind='tool',label='a@b',quote=q2),
             dict(kind='malware',label='f'*32,quote=q2),dict(kind='country',label='Germany',quote=q3),
             dict(kind='motivation',label='Revenge',quote=q3),
             dict(kind='activity',label='Future call',date='2099-03',quote=q1),
             dict(kind='activity',label='Malformed',date='2025-13',quote=q1),
             dict(kind='activity',label='Wrong month',date='2025-04',quote=q1),
             dict(kind='activity',label='Wrong year',date='2024',quote=q1),
             dict(kind='unknown',label='Rclone',quote=q2),'text',dict(kind='tool',label='R',quote=q2),
             dict(kind='tool',label='Rclone',quote=q2[:15]),dict(kind='tool',label='Rclone',quote=q1+'\n'+q2)]
        out=extract.validate(bad[:3]+good+bad[3:]+[good[2]],TEXT,CATALOG)
        self.assertEqual([(i['kind'],i['label']) for i in out],[(g['kind'],g['label'] if g['kind']!='technique' else CATALOG[g['id']]['name']) for g in good])
        self.assertEqual(out[0],dict(kind='technique',id='T1566.004',label='Spearphishing Voice',quote=q1))
        self.assertEqual(out[-1]['date'],'2025-03')
        # Without a local dictionary the pair is accepted as given. ATT&CK's "Parent: Sub" display form is accepted with one.
        self.assertEqual(extract.validate([bad[1]],TEXT,{})[0]['id'],'T1999')
        self.assertEqual(extract.validate([dict(good[0],label='Phishing: Spearphishing Voice')],TEXT,CATALOG)[0]['label'],'Spearphishing Voice')
        self.assertEqual(len(extract.validate([dict(kind='tool',label='Rclone',quote=q2)]*50,TEXT,{})),1)
        for raw in ({'items':[]},'[]',None):
            with self.assertRaises(ValueError):extract.validate(raw,TEXT,{})

    def test_only_eligible_documents_are_sent(self):
        self.store(article('Cisco Talos','https://blog.talosintelligence.com/cedar/','Cedar Glass PUBLIC fixture passage about the actor.'),
                   article('Cisco Talos','https://blog.talosintelligence.com/local/','Cedar Glass LOCAL fixture passage.',local=True),
                   article('newpublisher.org','https://newpublisher.org/research/cedar','Cedar Glass UNREVIEWED fixture passage.',unreviewed=True),
                   ar.document('Unit 42','Weekly roundup','https://unit42.paloaltonetworks.com/roundup/','Many groups were active.','2026-01-02','Research',
                               full=True,passages=['Cedar Glass MENTION appears once in this roundup.','Unrelated groups made other moves this week.']),
                   ar.document('Cisco Talos',TOPIC,'https://blog.talosintelligence.com/headline/','Cedar Glass HEADLINE','2026-01-03','Headline'))
        p=ar.profile(TOPIC)
        self.assertEqual([d['url'] for d in extract.eligible(p)],['https://blog.talosintelligence.com/cedar/'])
        self.assertEqual(p['intel']['eligible'],1)
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch',return_value=reply([])) as model:
            result=extract.run(p,10)
            self.assertEqual(result,dict(requested=1,stored=1,failed=0,items=0,returned=0,error='',errors={}))
            text=' '.join(self.sent(model))
            self.assertIn('PUBLIC',text)
            for word in ('LOCAL','UNREVIEWED','MENTION','HEADLINE'):self.assertNotIn(word,text)
            self.assertNotIn('offline-model',str(model.call_args.kwargs['json']))
            # Cached: an empty result counts as extracted and is never requested again.
            self.assertEqual(extract.run(ar.profile(TOPIC),10)['requested'],0)
            self.assertEqual(model.call_count,1)
        self.assertEqual(ar.profile(TOPIC)['intel']['status'],'ready')

    def test_text_limit(self):
        doc=article('Cisco Talos','https://blog.talosintelligence.com/cedar/','x')
        doc['passages']=['Cedar Glass passage '+str(i)+' '+'y'*1200 for i in range(20)]
        text=extract.text_for(doc)
        self.assertLessEqual(len(text),14000)
        self.assertEqual(text.split('\n')[1:],doc['passages'][:len(text.split('\n'))-1])

    def test_quota_stops_batch(self):
        self.store(*[article('Cisco Talos' if i%2 else 'Unit 42',f'https://{"blog.talosintelligence.com" if i%2 else "unit42.paloaltonetworks.com"}/cedar-{i}/',
                             f'Cedar Glass fixture passage number {i}.') for i in range(4)])
        req=httpx.Request('POST','https://api.moonshot.ai/v1/chat/completions')
        error=httpx.HTTPStatusError('quota',request=req,response=httpx.Response(429,request=req))
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch',side_effect=error) as model:
            result=extract.run(ar.profile(TOPIC),8)
        self.assertEqual(model.call_count,1)
        self.assertEqual((result['requested'],result['failed'],result['stored']),(1,1,0))
        self.assertIn('quota',result['error'])
        # Ordinary failures do not stop the other documents.
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch',side_effect=[reply('not a list'),reply([]),reply([]),reply([])]) as model:
            result=extract.run(ar.profile(TOPIC),8)
        self.assertEqual((result['requested'],result['failed'],result['stored']),(4,1,3))
        self.assertEqual(result['error'],'Model output failed validation')
        self.assertEqual(ar.profile(TOPIC)['intel']['status'],'partial')

    def test_aggregation_confidence(self):
        lines={'CISA':'Cedar Glass used Rclone to stage data before extortion in March 2025.',
               'Cisco Talos':'Cedar Glass used Rclone and AnyDesk after vishing calls to help desks.',
               'BleepingComputer':'Cedar Glass affiliates deployed BlackCat and used Ngrok tunnels.',
               'The Record':'Cedar Glass deployed BlackCat against hospitals in the United States.'}
        urls={'CISA':'https://www.cisa.gov/news-events/cedar','Cisco Talos':'https://blog.talosintelligence.com/cedar/',
              'BleepingComputer':'https://www.bleepingcomputer.com/news/security/cedar/','The Record':'https://therecord.media/cedar'}
        replies={'CISA':[dict(kind='tool',label='Rclone',quote=lines['CISA'][:45]),
                         dict(kind='activity',label='Staged data with Rclone',date='2025-03',quote=lines['CISA'])],
                 'Cisco Talos':[dict(kind='tool',label='rclone',quote=lines['Cisco Talos'][:40]),dict(kind='tool',label='AnyDesk',quote=lines['Cisco Talos'][:50]),
                                dict(kind='technique',id='T1566.004',label='Spearphishing Voice',quote=lines['Cisco Talos'])],
                 'BleepingComputer':[dict(kind='malware',label='BlackCat',quote=lines['BleepingComputer'][:45]),dict(kind='tool',label='Ngrok',quote=lines['BleepingComputer'])],
                 'The Record':[dict(kind='malware',label='BlackCat',quote=lines['The Record'][:45]),dict(kind='sector',label='Healthcare',quote=lines['The Record'])]}
        self.store(*[article(s,urls[s],lines[s]) for s in lines],
                   ar.document('MITRE ATT&CK',TOPIC,'https://attack.mitre.org/groups/G9901/','Fictional catalog entry.','2026-01-01','Profile',
                               external='G9901',aliases=[],relations=[['Technique','T1059 · Command and Scripting Interpreter'],['Technique','T1566.004 · Spearphishing Voice']]))
        bundle={'objects':[dict(type='attack-pattern',id='a'+tid,name=v['name'],external_references=[dict(source_name='mitre-attack',external_id=tid)],
                                kill_chain_phases=[dict(kill_chain_name='mitre-attack',phase_name=t.lower().replace(' ','-')) for t in v['tactics']])
                           for tid,v in CATALOG.items()]}
        with ar.connect() as db:
            db.execute("INSERT INTO state VALUES('attack-techniques',?)",(json.dumps(sources.parse_techniques(bundle)),))
        def kimi(url,**kw):
            text=json.loads(kw['json']['messages'][1]['content'])['text']
            return reply(next(replies[s] for s in lines if lines[s] in text))
        before=ar.profile(TOPIC)
        self.assertEqual(before['intel']['status'],'none')
        self.assertEqual([t['confidence'] for t in before['intel']['techniques']],['Catalog','Catalog'])
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch',side_effect=kimi):
            self.assertEqual(extract.run(before,8)['stored'],4)
        p=ar.profile(TOPIC)
        intel=p['intel']
        self.assertEqual((intel['status'],intel['extracted'],intel['eligible'],intel['catalog']),('ready',4,4,True))
        tools={e['label']:e for e in intel['tools']}
        self.assertEqual([e['label'] for e in intel['tools']],['Rclone','AnyDesk','Ngrok'])
        self.assertEqual((tools['Rclone']['confidence'],tools['Rclone']['groups']),('High',2))
        self.assertEqual(tools['Rclone']['support'][0]['doc'],next(d['id'] for d in p['docs'] if d['source']=='CISA'))
        self.assertIn('Authoritative',tools['Rclone']['basis'])
        self.assertEqual(tools['AnyDesk']['confidence'],'Moderate')
        self.assertEqual(tools['Ngrok']['confidence'],'Low')
        self.assertEqual([(e['label'],e['confidence'],e['groups']) for e in intel['malware']],[('BlackCat','Moderate',2)])
        self.assertEqual(intel['sectors'][0]['label'],'Healthcare')
        tech={e['id']:e for e in intel['techniques']}
        profile_id=next(d['id'] for d in p['docs'] if d['category']=='Profile')
        self.assertEqual(tech['T1566.004']['confidence'],'Moderate')
        self.assertIn(profile_id,tech['T1566.004']['docs'])
        self.assertEqual(tech['T1566.004']['tactics'],['Initial Access'])
        self.assertEqual((tech['T1059']['confidence'],tech['T1059']['tactics'],tech['T1059']['support']),('Catalog',['Execution'],[]))
        self.assertEqual([e['id'] for e in intel['techniques']],['T1566.004','T1059'])
        self.assertEqual(intel['activity'][0]['date'],'2025-03')
        ids={d['id'] for d in p['docs']}
        for field in ('techniques','tools','malware','sectors'):
            for e in intel[field]:self.assertTrue(set(e['docs'])<=ids)
        extracted=[t for t in p['timeline'] if t['label']=='Extracted activity']
        self.assertEqual(len(extracted),1)
        self.assertEqual(p['timeline'],sorted(p['timeline'],key=lambda t:t['date'],reverse=True))
        self.assertEqual(p['coverage']['Tradecraft'],2+3+1)
        # A quoted dated action closes the dated-activity gap. Nothing else about the gap list changes.
        self.assertEqual(p['gaps'],[g for g in before['gaps'] if g!='Dated activity'])
        self.assertNotIn('Tradecraft',p['gaps'])
        # A document that is no longer eligible stops counting.
        with ar.connect() as db:
            row=db.execute('SELECT id,payload FROM docs WHERE payload LIKE ?',('%therecord.media%',)).fetchone()
            doc=json.loads(row[1]);doc['unreviewed']=True
            db.execute('UPDATE docs SET payload=? WHERE id=?',(json.dumps(doc),row[0]))
        self.assertEqual(ar.profile(TOPIC)['intel']['malware'][0]['confidence'],'Low')

    def test_fresh_profile(self):
        p=ar.profile('No such fixture group')
        intel=p['intel']
        self.assertEqual((intel['status'],intel['extracted'],intel['eligible'],intel['catalog']),('none',0,0,False))
        for field in ('techniques','tools','malware','sectors','countries','motivations','activity'):
            self.assertEqual(intel[field],[])
        self.assertEqual(p['coverage']['Tradecraft'],0)

    def test_technique_dictionary(self):
        bundle={'objects':[dict(id='g',type='intrusion-set',name='Example group',external_references=[dict(source_name='mitre-attack',external_id='G9900')]),
            dict(id='t1',type='attack-pattern',name='Spearphishing Voice',external_references=[dict(source_name='mitre-attack',external_id='T1566.004')],
                 kill_chain_phases=[dict(kill_chain_name='mitre-attack',phase_name='initial-access'),dict(kill_chain_name='other',phase_name='impact')]),
            dict(id='t2',type='attack-pattern',name='Application Layer Protocol',external_references=[dict(source_name='mitre-attack',external_id='T1071')],
                 kill_chain_phases=[dict(kill_chain_name='mitre-attack',phase_name='command-and-control'),dict(kill_chain_name='mitre-attack',phase_name='execution')]),
            dict(id='t3',type='attack-pattern',name='Old',revoked=True,external_references=[dict(source_name='mitre-attack',external_id='T1000')]),
            dict(id='t4',type='attack-pattern',name='Older',x_mitre_deprecated=True,external_references=[dict(source_name='mitre-attack',external_id='T1001')]),
            dict(id='r',type='relationship',source_ref='g',target_ref='t1',relationship_type='uses')]}
        self.assertEqual(sources.parse_techniques(bundle),{'T1566.004':dict(name='Spearphishing Voice',tactics=['Initial Access']),
                         'T1071':dict(name='Application Layer Protocol',tactics=['Execution','Command and Control'])})
        self.assertEqual(sources.parse_attack(bundle)[0]['relations'],[['Technique','T1566.004 · Spearphishing Voice']])
        self.assertEqual(extract.techniques(),{})
        with patch.object(sources,'fetch',return_value=bundle):
            self.assertEqual(sources.attack()[0]['title'],'Example group')
        self.assertEqual(extract.techniques()['T1071']['tactics'],['Execution','Command and Control'])

    def test_shipped_catalog_and_renames(self):
        with patch.object(extract,'BUNDLED',self.shipped):
            cat=extract.techniques()
            self.assertGreater(len(cat),500)
            self.assertTrue(ar.profile('no such subject')['intel']['catalog'])
        self.assertIn(cat['T1566.004']['tactics'],(['Initial Access'],))
        text='Example line. The operators install a remote support tool and phone the victim to gain access to the machine.'
        q=text[14:90]
        raw=[dict(kind='technique',id='T1219',label='Remote Access Software',quote=q),
             dict(kind='technique',id='T1566.003',label='Spearphishing Voice',quote=q),
             dict(kind='technique',id='T9999',label='Made Up Technique',quote=q)]
        # An older official name for the same id is kept under the current name. A mismatched or unknown id is dropped.
        self.assertEqual([(i['id'],i['label']) for i in extract.validate(raw,text,cat)],[('T1219',cat['T1219']['name'])])
        bundle={'objects':[dict(type='attack-pattern',name='Hide',external_references=[dict(source_name='mitre-attack',external_id='T1564')],
            kill_chain_phases=[dict(kill_chain_name='mitre-attack',phase_name='stealth'),dict(kill_chain_name='mitre-attack',phase_name='brand-new-tactic')])]}
        self.assertEqual(sources.parse_techniques(bundle)['T1564']['tactics'],['Stealth','Brand New Tactic'])

    def test_copied_quotes_duplicates_and_cut_off_replies(self):
        text='Title line\nThe group\u2019s operators used \u201cRclone\u201d \u2013 a file copy tool \u2013 to move data out.'
        got=extract.validate([dict(kind='tool',label='Rclone',quote='The group\'s operators used "Rclone" - a file copy tool')],text,{})
        # Straightened quotes and dashes still match, and the stored quote is the report's own text.
        self.assertEqual(len(got),1);self.assertIn(got[0]['quote'],text)
        self.assertEqual(extract.validate([dict(kind='tool',label='Rclone',quote='The operators of the group used Rclone to move data')],text,{}),[])
        self.assertEqual(sources.json_list('Here you go: [{"a":1},{"b":2},{"c":'),[{'a':1},{'b':2}])
        self.assertEqual(sources.json_list('\x60\x60\x60json\n[1]\n\x60\x60\x60'),[1])
        with self.assertRaises(ValueError):sources.json_list('no list here')
        with self.assertRaises(ValueError):sources.kimi_text(dict(choices=[dict(finish_reason='length',message=dict(content=''))]))
        with patch.dict(os.environ,KIMI_MODEL='kimi-k3.1-pro'):self.assertEqual(sources.kimi_body([])['reasoning_effort'],'low')
        with patch.dict(os.environ,KIMI_MODEL='kimi-k2.6'):self.assertNotIn('reasoning_effort',sources.kimi_body([]))
        same='Cedar Glass identical article body stored under two addresses.'
        self.store(article('Unit 42','https://unit42.paloaltonetworks.com/cedar-copy/',same),article('Unit 42','https://unit42.paloaltonetworks.com/cedar-copy',same))
        self.assertEqual(len(extract.eligible(ar.profile(TOPIC))),1)

    def test_citing_does_not_merge_the_cited(self):
        a='https://unit42.paloaltonetworks.com/cedar-a/';b='https://blog.talosintelligence.com/cedar-b/'
        self.store(article('Unit 42',a,'Cedar Glass first primary observation in this fixture.'),
                   article('Cisco Talos',b,'Cedar Glass second primary observation in this fixture.'),
                   dict(article('The Record','https://therecord.media/cedar-news','Cedar Glass news coverage of both reports.'),references=[a,b]))
        d={x['source']:x['cluster'] for x in ar.profile(TOPIC)['docs'] if x['category']=='Research'}
        self.assertNotEqual(d['Unit 42'],d['Cisco Talos'])
        self.assertEqual(d['The Record'],d['Unit 42'])

    def test_api_extract(self):
        with patch.dict(os.environ,AI_PROVIDER='',KIMI_API_KEY=''),patch.object(extract,'fetch') as model:
            r=self.client.post('/api/extract',json={'q':TOPIC},headers=self.headers)
            self.assertEqual(r.status_code,400)
            self.assertIn('Kimi',r.json()['detail'])
            model.assert_not_called()
        self.assertEqual(self.client.post('/api/extract',json={'q':TOPIC}).status_code,403)
        self.store(article('Cisco Talos','https://blog.talosintelligence.com/cedar/','Cedar Glass used Rclone in this fixture passage.'))
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch',return_value=reply([])):
            self.assertTrue(server.lock.acquire(blocking=False))
            try:self.assertEqual(self.client.post('/api/extract',json={'q':TOPIC},headers=self.headers).status_code,409)
            finally:server.lock.release()
            # 2.5.2: the request starts a background job. The result arrives through /api/status.
            self.assertTrue(self.client.post('/api/extract',json={'q':TOPIC},headers=self.headers).json()['running'])
            self.assertTrue(server.lock.acquire(timeout=10));server.lock.release()
            self.assertEqual(self.client.get('/api/status').json()['extract']['stored'],1)
        self.assertFalse(server.lock.locked())

    def test_snapshot_and_investigation(self):
        line='Cedar Glass used Rclone to copy files during the January 2026 intrusion.'
        self.store(article('Cisco Talos','https://blog.talosintelligence.com/cedar/',line))
        uid=logbook.start(TOPIC,'local')
        logbook.finish(uid,ar.profile(TOPIC))
        self.assertEqual(logbook.read(uid)['intel']['status'],'none')
        rows=[]
        with patch.dict(os.environ,dict(KIMI,BRAVE_SEARCH_API_KEY='',OTX_API_KEY='')),patch.object(sources,'fetch',side_effect=ValueError('offline')),\
             patch.object(extract,'fetch',return_value=reply([dict(kind='tool',label='Rclone',quote=line)])) as model,\
             patch.object(ranking,'fetch',return_value=reply('invalid')) as draft:
            with ExitStack() as stack:
                for fn in ('malpedia','live_posts','posts','bibliography','feed','discover'):
                    stack.enter_context(patch.object(sources,fn,return_value=[]))
                uid=logbook.start(TOPIC,'quick')
                discovery.investigate(TOPIC,'quick',True,lambda trace,r:rows.append(trace['stage']))
                self.assertTrue(logbook.finish(uid,server.profile(TOPIC)))
        self.assertEqual(model.call_count,1)
        snap=logbook.read(uid)
        self.assertEqual(snap['discovery']['extraction'],'1 of 1 reports · 1 items kept of 1 returned')
        self.assertIn('Kimi extraction',[r['name'] for r in snap['discovery']['providers']])
        self.assertEqual(snap['intel']['tools'][0]['label'],'Rclone')
        self.assertIn('Kimi · extracting tradecraft',rows)
        self.assertLess(rows.index('Kimi · extracting tradecraft'),rows.index('Kimi · checking cited assessment'))
        with patch.dict(os.environ,KIMI),patch.object(extract,'fetch') as model,patch.object(ranking,'fetch',return_value=reply('invalid')):
            r=server.save(server.Action(mode='ai',q=TOPIC))
            model.assert_not_called()
        self.assertEqual(server.saved(r['id'])['intel']['tools'][0]['label'],'Rclone')
