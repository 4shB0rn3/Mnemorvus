"""2.6.1: PDF page furniture (repeated headers and footers) removed from passages; stored quotes survive.
Disposable SQLite databases, invented excerpts. No network."""
import tempfile
from pathlib import Path
import os
import json
import copy
from unittest import TestCase
from unittest.mock import patch

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, discovery, evidence, extract, pdf_reader, ranking

TOPIC='Cedar Glass'
URL='https://www.cisa.gov/sites/default/files/2026-01/aa26-010a_cedar_glass.pdf'
CISA='FBI  CISA TLP:CLEAR Page {} of 14 | Product ID: AA23-320A TLP:CLEAR '
JOINT='TLP:CLEAR FBI | CISA | RCMP | ASD’s ACSC AFP | CCCS | NCSC-UK Page {} of 17 | Product ID: AA23-320A TLP:CLEAR '
TEXT=['Cedar Glass (also known as Glass Wren) engages in data extortion and several other criminal activities.',
      'Cedar Glass used Rclone to copy files during the January 2026 intrusion.',
      'Table 3: Domains Used by Cedar Glass Threat Actors Domains victimname-sso[.]com',
      'MITIGATIONS The FBI and CISA recommend organizations implement the mitigations below.']
COVER=('To report suspicious activity contact your local FBI field office. This document is distributed as TLP:CLEAR. '
       'Sources may use TLP:CLEAR when information carries minimal or no foreseeable risk.')

def raw():
    return [COVER]+[CISA.format(n)+t for n,t in zip(range(2,6),TEXT)]

class FurnitureTests(TestCase):
    def test_header_removed_text_kept(self):
        out=evidence.pdf_furniture(raw())
        self.assertEqual(out,[COVER]+TEXT)          # a TLP marker inside a sentence is text

    def test_joint_header_and_odd_page(self):
        passages=[JOINT.format(2)+'▪ July 29, 2026: U.S. and international federal organizations identified new TTPs.',
                  JOINT.format(3)+'Update July 29, 2026: ▪ Posed as employees.',
                  'Page 4 of 17 | Product ID: AA23-320A TLP:CLEAR TLP:CLEAR FBI | CISA | RCMP | ASD’s ACSC AFP | CCCS | NCSC-UK While Cedar Glass began with phishing.',
                  JOINT.format(5)+'Notes 1 Example blog.',
                  'Definitions and Usage. TLP:CLEAR TLP:CLEAR Co-Authored by: Actions for Organizations']
        self.assertEqual(evidence.pdf_furniture(passages),
                         ['▪ July 29, 2026: U.S. and international federal organizations identified new TTPs.',
                          'Update July 29, 2026: ▪ Posed as employees.','While Cedar Glass began with phishing.','Notes 1 Example blog.',
                          'Definitions and Usage. Co-Authored by: Actions for Organizations'])

    def test_short_header_word_not_repeated_is_kept(self):
        # "MITIGATIONS" looks like a header word but appears after one page marker only.
        self.assertTrue(evidence.pdf_furniture(raw())[4].startswith('MITIGATIONS The FBI'))

    def test_alignment_and_never_empty(self):
        d=ar.document('CISA',TOPIC+' advisory',URL,COVER,'2026-01-10','Research',full=True,
                      passages=raw()+[CISA.format(6)],page_map=[1,2,3,4,5,6],sections=['a','b','c','d','e','f'])
        evidence.pdf_clean(d)
        self.assertEqual(d['passages'],[COVER]+TEXT)
        self.assertEqual((d['page_map'],d['sections']),([1,2,3,4,5],['a','b','c','d','e']))
        lone=ar.document('CISA','x',URL,'x','2026-01-10','Research',full=True,passages=['TLP:CLEAR Page 1 of 1'],page_map=[1])
        evidence.pdf_clean(lone)
        self.assertEqual(lone['passages'],['TLP:CLEAR Page 1 of 1'])

    def test_non_pdf_untouched(self):
        web=ar.document('Cisco Talos',TOPIC,'https://blog.talosintelligence.com/cedar/',COVER,'2026-01-10','Research',
                        full=True,passages=raw())
        before=copy.deepcopy(web)
        evidence.furniture([web])
        self.assertEqual(web,before)

    def test_read_time_pdf(self):
        pages=[COVER]+[CISA.format(n)+t for n,t in zip(range(2,6),TEXT)]
        with patch.object(pdf_reader,'extract',return_value=dict(title='',pages=pages,partial=False)):
            for d in (pdf_reader.from_pdf(b'%PDF-x','CISA',URL),pdf_reader.from_pdf(b'%PDF-x',label='Local copy')):
                self.assertEqual(d['passages'],[COVER]+TEXT)
                self.assertEqual(d['page_map'],[1,2,3,4,5])

    def test_quote_cleaning(self):
        body='\n'.join([COVER]+TEXT)
        q='TLP:CLEAR Page 3 of 14 | Product ID: AA23-320A TLP:CLEAR Cedar Glass used Rclone to copy files'
        self.assertEqual(evidence.pdf_quote(q,lambda x:x in body),'Cedar Glass used Rclone to copy files')
        q='other criminal activities. FBI  CISA TLP:CLEAR Page 3 of 14 | Product ID: AA23-320A TLP:CLEAR Cedar Glass'
        self.assertEqual(evidence.pdf_quote(q,lambda x:x in body),'')       # spans two passages: not in the text
        self.assertEqual(evidence.pdf_quote('Cedar Glass used Rclone to copy files',lambda x:True),'')

class StoredTests(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        p=patch.object(extract,'BUNDLED',Path(tmp.name)/'absent.json');p.start();self.addCleanup(p.stop)
        # Stored by 2.6, before page furniture was removed at read time.
        self.doc=ar.document('CISA',TOPIC+' advisory',URL,COVER,'2026-01-10','Research',full=True,
                             passages=raw(),page_map=[1,2,3,4,5])
        with ar.connect() as db:ar.persist(db,[self.doc])
        self.uid=self.doc['id']

    def test_profile_cleans_stored_pdf_and_keeps_extracted_quote(self):
        quote='TLP:CLEAR Page 3 of 14 | Product ID: AA23-320A TLP:CLEAR Cedar Glass used Rclone to copy files'
        extract.store(self.uid,TOPIC,dict(model='test',chars=1,items=[dict(kind='tool',label='Rclone',quote=quote)]))
        p=ar.profile(TOPIC)
        d=next(d for d in p['docs'] if d['id']==self.uid)
        self.assertFalse(any('Page ' in s or 'Product ID' in s for s in d['passages']))
        self.assertEqual(len(d['page_map']),len(d['passages']))
        tool=next(t for t in p['intel']['tools'] if t['label']=='Rclone')
        self.assertEqual(tool['support'],[dict(doc=self.uid,quote='Cedar Glass used Rclone to copy files')])

    def test_cached_assessment_quote_kept(self):
        quote='TLP:CLEAR Page 3 of 14 | Product ID: AA23-320A TLP:CLEAR Cedar Glass used Rclone to copy files'
        draft=[dict(text='Cedar Glass steals data.',doc=self.uid,support=[dict(doc=self.uid,quote=quote)])]
        trace=dict(mode='quick',started='2026-01-01T00:00:00+00:00',queries=[dict(term=TOPIC)],stage='Complete')
        with ar.connect() as db:
            db.execute('INSERT INTO state VALUES(?,?)',(discovery.state_key(TOPIC),json.dumps(dict(trace=trace,draft=draft))))
        p=discovery.enrich_live(ar.profile(TOPIC))
        self.assertNotIn('warning',p)
        self.assertEqual(p['ai'][0]['support'][0]['quote'],'Cedar Glass used Rclone to copy files')
        d=next(d for d in p['docs'] if d['id']==self.uid)
        self.assertTrue(ranking.supported(d,p['ai'][0]['support'][0]['quote']))
