"""Investigation snapshots use disposable SQLite databases and simulated requests."""
import tempfile
from pathlib import Path
import os
import json
from unittest import TestCase
from unittest.mock import patch
from fastapi.testclient import TestClient

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, discovery, server, logbook, sources, ranking

class HistoryTests(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token}
    def test_repeat_local_and_readonly(self):
        with patch.object(sources,'fetch') as net,patch.object(ranking,'fetch') as model:
            for case in ['N0n','N0n','no such subject']:
                resp=self.client.post('/api/investigations',json={'q':case},headers=self.headers)
                self.assertEqual(resp.status_code,200)
            rows=self.client.get('/api/investigations').json()
            self.assertEqual([r['id'] for r in rows],[3,2,1])
            self.assertEqual(rows[0]['documents'],0)
            self.assertNotIn('payload',rows[0])
            self.assertEqual(rows[1]['queries'],0)
            old=self.client.get('/api/investigations/1').json()
            self.assertTrue(old['edges'] and old['docs'] and old['iocs'])
            with ar.connect() as db:
                db.execute("DELETE FROM docs")
            self.assertFalse(ar.profile('N0n')['docs'])
            self.assertEqual(self.client.get('/api/investigations/1').json(),old)
            self.assertFalse(logbook.finish(1,ar.profile('N0n')))
            self.assertEqual(logbook.read(1),old)
            net.assert_not_called()
            model.assert_not_called()
    def test_invalid_submission(self):
        self.assertEqual(self.client.post('/api/investigations',json={'q':'X'}).status_code,403)
        self.assertEqual(self.client.post('/api/investigations',headers=self.headers,json={'q':' '}).status_code,400)
        self.assertEqual(self.client.get('/api/investigations/71').status_code,404)
        self.assertFalse(logbook.entries())
    def test_interrupt(self):
        logbook.recover()
        uid=logbook.start('N0n','standard')
        logbook.checkpoint(uid,self.trace())
        logbook.recover()
        self.assertEqual(logbook.entries()[0]['status'],'Interrupted')
        self.assertIn('discovery',logbook.read(uid))
        self.assertTrue(logbook.read(uid)['docs'])
        logbook.recover()
        self.assertEqual(len(logbook.entries()),1)
    def trace(self):
        return dict(queries=[dict(term='N0n')],stage='Searching',started=ar.now(),mode='standard')
    def test_reconstruction(self):
        p=ar.profile('N0n')
        d=p['docs'][0]
        draft=[dict(text='Artificial assessment',support=[dict(doc=d['id'],quote=d['summary'][:45])])]
        with ar.connect() as db:
            db.execute('INSERT INTO state VALUES(?,?)',(discovery.state_key('N0n'),json.dumps(dict(trace=self.trace(),draft=draft))))
        logbook.recover()
        logbook.recover()
        self.assertEqual(len(logbook.entries()),1)
        self.assertEqual(logbook.entries()[0]['status'],'Reconstructed')
        self.assertEqual(logbook.read(1)['ai'],draft)
    def test_missing_result(self):
        with patch.object(discovery,'investigate',side_effect=RuntimeError('never store messages containing private values')):
            self.assertTrue(server.lock.acquire(blocking=False))
            server.work('N0n','standard')
        self.assertEqual(logbook.entries()[0]['status'],'Incomplete')
        self.assertNotIn('private values',str(logbook.read(1)))
        self.assertFalse(server.lock.locked())
    def test_before_worker_runs(self):
        with patch.object(server.threading,'Thread') as thread:
            data=server.collect(server.Action(mode='quick',q='Example'))
            try:
                self.assertTrue(data['running'])
                self.assertEqual(data['history_id'],logbook.entries()[0]['id'])
                self.assertEqual(logbook.entries()[0]['status'],'Running')
                thread.return_value.start.assert_called_once()
            finally:
                server.lock.release()
                server.progress={'running':False,'results':[]}
