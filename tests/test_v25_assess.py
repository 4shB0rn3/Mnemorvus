"""Assessment drafts see stored passages and are judged statement by statement. No provider requests."""
import tempfile
from pathlib import Path
import os
import json
from unittest import TestCase
from unittest.mock import patch

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, ranking

BODY=['Grey Heron runs callback phishing campaigns against law firms and asks victims to phone a fake support desk.',
      'The operators install Zoho Assist and then use Rclone to copy files out before sending an extortion note.',
      'No file encryption was observed in any of the 14 intrusions that the responders investigated.']
class AssessTests(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        docs=[ar.document(s,'Grey Heron report',u,'Grey Heron is a fictional extortion group used in unit tests.',date='2026-05-01',
                          full=True,passages=BODY+['Grey Heron closing note from '+s+'.'],sections=['']*4,iocs=[],references=[])
              for s,u in [('Unit 42','https://unit42.paloaltonetworks.com/grey-heron/'),('Sygnia','https://www.sygnia.co/blog/grey-heron/')]]
        docs.append(ar.document('Local PDF','Grey Heron notes','local-pdf:9','PRIVATE NOTE about Grey Heron',local=True,full=True,passages=['PRIVATE PASSAGE on Grey Heron']))
        with ar.connect() as db:ar.persist(db,docs)
        self.p=ar.profile('Grey Heron')
        self.sent=[]
    def reply(self,make):
        def fake(url,**kw):
            prompt=json.loads(kw['json']['messages'][1]['content']);self.sent.append(prompt)
            return dict(choices=[dict(message=dict(content=json.dumps(make(prompt['sources']))))])
        return fake
    def run_assess(self,make,stats=None):
        with patch.dict(os.environ,AI_PROVIDER='kimi',KIMI_API_KEY='fake'),patch.object(ranking,'fetch',self.reply(make)):
            return ranking.assess(self.p,stats)
    def test_passages_are_sent_and_private_text_is_not(self):
        out=self.run_assess(lambda s:[dict(text='Grey Heron uses remote support tools before copying data out.',
                                           citations=[dict(id=next(iter(s)),quote=BODY[1][:80])])])
        blob=json.dumps(self.sent)
        self.assertIn('Zoho Assist',blob);self.assertIn('Rclone',blob)
        self.assertNotIn('PRIVATE',blob)
        self.assertEqual(len(self.sent[0]['sources']),2)
        self.assertTrue(ranking.supported(next(d for d in self.p['docs'] if d['id']==out[0]['doc']),out[0]['support'][0]['quote']))
    def test_bad_statement_is_dropped_alone(self):
        def make(s):
            k=list(s)
            return [dict(text='Grey Heron is described as an extortion group.',citations=[dict(id=k[0],quote=BODY[0][:60])]),
                    dict(text='A reworded quote that is not in the evidence.',citations=[dict(id=k[0],quote='Grey Heron operators phone their victims directly')]),
                    dict(text='Responders reported 99 intrusions without encryption.',citations=[dict(id=k[1],quote=BODY[2][:70])]),
                    dict(text='Responders saw no encryption across 14 intrusions.',citations=[dict(id=k[1],quote=BODY[2])]),
                    'not an object']
        stats={}
        out=self.run_assess(make,stats)
        self.assertEqual([o['text'][:10] for o in out],['Grey Heron','Responders'])
        self.assertEqual((stats['kept'],stats['dropped']),(2,3))
        self.assertEqual(stats['reasons'],{'Unsupported citation':1,'Unsupported number':1,'Unusable draft':1})
        self.assertIn('2 statement(s) kept · 3 dropped',ranking.note(stats))
    def test_quote_cannot_span_blocks_and_all_bad_raises(self):
        with self.assertRaises(ValueError):
            self.run_assess(lambda s:[dict(text='A statement resting on a stitched quote.',
                                           citations=[dict(id=next(iter(s)),quote=BODY[0][-30:]+'\n'+BODY[1][:30])])])
        with self.assertRaises(ValueError):self.run_assess(lambda s:{'text':'not a list'})
    def test_name_digits_and_cited_years_are_not_new_figures(self):
        self.p['aliases']=['UNC5521'];first=self.p['docs'][0]
        def make(s):
            k=list(s)
            return [dict(text='Grey Heron, also tracked as UNC5521, relies on callback phishing.',citations=[dict(id=k[0],quote=BODY[0][:60])]),
                    dict(text='Reporting from 2026 describes callback phishing by Grey Heron.',citations=[dict(id=k[0],quote=BODY[0][:60])]),
                    dict(text='Grey Heron hit 300 firms through callback phishing.',citations=[dict(id=k[0],quote=BODY[0][:60])])]
        for d in self.p['docs']:d['passages']=d.get('passages',[])+['This note was written in 2026 for the test.']
        out=self.run_assess(make)
        self.assertEqual(len(out),2)
    def test_up_to_eight(self):
        out=self.run_assess(lambda s:[dict(text='Statement number is omitted to keep digits out, item '+'x'*i,
                                           citations=[dict(id=next(iter(s)),quote=BODY[0][:50])]) for i in range(11)])
        self.assertEqual(len(out),8)
    def test_budget_is_bounded(self):
        big=[ar.document('Cisco Talos','Grey Heron deep dive %d'%i,'https://blog.talosintelligence.com/grey-heron-%d/'%i,'Grey Heron summary.',
                         date='2026-04-01',full=True,passages=['Grey Heron filler paragraph %d of report %d. '%(j,i)+'word '*300 for j in range(40)],sections=['']*40,iocs=[],references=[]) for i in range(20)]
        with ar.connect() as db:ar.persist(db,big)
        self.p=ar.profile('Grey Heron')
        with patch.dict(os.environ,AI_PROVIDER='kimi',KIMI_API_KEY='fake'),patch.object(ranking,'fetch',self.reply(lambda s:[])):
            with self.assertRaises(ValueError):ranking.assess(self.p)
        self.assertEqual(len(self.sent[-1]['sources']),14)
        self.assertLess(len(json.dumps(self.sent[-1])),60000)
