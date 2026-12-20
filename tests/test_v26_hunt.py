"""2.6 C2: hunt pack. Golden KQL for indicator templates, local checks on simulated Kimi drafts, job and storage. No network."""
import tempfile
from pathlib import Path
import os
import json
import copy
import httpx
from unittest import TestCase
from unittest.mock import patch
from fastapi.testclient import TestClient

tmp=tempfile.TemporaryDirectory()
os.environ['MNEMORVUS_HOME']=tmp.name
os.environ['PYTHON_DOTENV_DISABLED']='1'
import archive as ar, config, server, logbook, extract, hunt

TOPIC='Cedar Glass'
KIMI={'AI_PROVIDER':'kimi','KIMI_API_KEY':'offline-model'}
HEAD='// Mnemorvus · Cedar Glass · approved indicators only · review before use\nlet lookback = 30d;\n'
A64='a'*64;B40='b'*40;C32='c'*32

def row(kind,value,status='Approved'):
    return dict(kind=kind,value=value,status=status)

ALL=[row('IPv4','45.77.10.1'),row('IPv4','45.77.10.2','Pending'),row('IPv4','45.77.10.3','Rejected'),row('Domain','Cedar-Glass-C2.com'),
     row('URL','https://files.cedar-glass-c2.com/a?x=1'),row('SHA-256','A'*64),row('SHA-1',B40),row('MD5',C32),
     row('IPv4','45.77.10.1'),row('Endpoint','cedar-glass-c2.com:8443'),row('IPv6','2001:4860::8888')]

GOLDEN={
'ioc-devicenetworkevents':HEAD+'''let ips = dynamic(["45.77.10.1"]);
let domains = dynamic(["cedar-glass-c2.com"]);
let urls = dynamic(["files.cedar-glass-c2.com/a?x=1"]);
DeviceNetworkEvents
| where TimeGenerated > ago(lookback)
| where RemoteIP in (ips) or RemoteUrl has_any (domains) or RemoteUrl has_any (urls)
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemoteUrl, RemotePort, ActionType
| take 500''',
'ioc-devicefileevents':HEAD+f'''let sha256 = dynamic(["{A64}"]);
let sha1 = dynamic(["{B40}"]);
let md5 = dynamic(["{C32}"]);
DeviceFileEvents
| where TimeGenerated > ago(lookback)
| where SHA256 in~ (sha256) or SHA1 in~ (sha1) or MD5 in~ (md5)
| project TimeGenerated, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5, InitiatingProcessAccountName, InitiatingProcessFileName
| take 500''',
'ioc-deviceprocessevents':HEAD+f'''let sha256 = dynamic(["{A64}"]);
let sha1 = dynamic(["{B40}"]);
let md5 = dynamic(["{C32}"]);
DeviceProcessEvents
| where TimeGenerated > ago(lookback)
| where SHA256 in~ (sha256) or InitiatingProcessSHA256 in~ (sha256) or SHA1 in~ (sha1) or InitiatingProcessSHA1 in~ (sha1) or MD5 in~ (md5) or InitiatingProcessMD5 in~ (md5)
| project TimeGenerated, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA256
| take 500''',
'ioc-emailevents':HEAD+'''let domains = dynamic(["cedar-glass-c2.com"]);
let ips = dynamic(["45.77.10.1"]);
EmailEvents
| where TimeGenerated > ago(lookback)
| where SenderFromDomain in~ (domains) or SenderMailFromDomain in~ (domains) or SenderIPv4 in (ips)
| project TimeGenerated, NetworkMessageId, SenderFromAddress, SenderFromDomain, SenderMailFromDomain, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes
| take 500''',
'ioc-emailurlinfo':HEAD+'''let domains = dynamic(["cedar-glass-c2.com"]);
let urls = dynamic(["files.cedar-glass-c2.com/a?x=1"]);
EmailUrlInfo
| where TimeGenerated > ago(lookback)
| where UrlDomain in~ (domains) or Url has_any (urls)
| project TimeGenerated, NetworkMessageId, Url, UrlDomain, UrlLocation
| take 500''',
'ioc-signinlogs':HEAD+'''let ips = dynamic(["45.77.10.1"]);
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback)
| where IPAddress in (ips)
| project TimeGenerated, Type, UserPrincipalName, IPAddress, AppDisplayName, ResultType, ResultDescription, Location, ConditionalAccessStatus
| take 500''',
'ioc-commonsecuritylog':HEAD+'''let ips = dynamic(["45.77.10.1"]);
let domains = dynamic(["cedar-glass-c2.com"]);
let urls = dynamic(["files.cedar-glass-c2.com/a?x=1"]);
CommonSecurityLog
| where TimeGenerated > ago(lookback)
| where SourceIP in (ips) or DestinationIP in (ips) or DestinationHostName in~ (domains) or RequestURL has_any (domains) or RequestURL has_any (urls)
| project TimeGenerated, DeviceVendor, DeviceProduct, Activity, SourceIP, DestinationIP, DestinationPort, DestinationHostName, RequestURL, DeviceAction
| take 500''',
'ioc-syslog':HEAD+'''let ips = dynamic(["45.77.10.1"]);
let domains = dynamic(["cedar-glass-c2.com"]);
Syslog
| where TimeGenerated > ago(lookback)
| where SyslogMessage has_any (ips) or SyslogMessage has_any (domains)
| project TimeGenerated, Computer, HostName, ProcessName, Facility, SeverityLevel, SyslogMessage
| take 500''',
'ioc-securityevent':HEAD+f'''let ips = dynamic(["45.77.10.1"]);
let hashes = dynamic(["{A64}","{B40}","{C32}"]);
SecurityEvent
| where TimeGenerated > ago(lookback)
| where (EventID in (4624, 4625, 4648) and IpAddress in (ips)) or FileHash in~ (hashes)
| project TimeGenerated, Computer, EventID, Activity, Account, IpAddress, LogonType, Process, FileHash
| take 500''',
}

class TemplateTests(TestCase):
    def test_golden_per_table(self):
        out=hunt.templates(dict(name=TOPIC,iocs=ALL))
        self.assertEqual([q['id'] for q in out],list(GOLDEN))
        for q in out:
            with self.subTest(q['id']):
                self.assertEqual(q['kql'],GOLDEN[q['id']])
                self.assertEqual(q['kind'],'indicator')
                self.assertEqual(q['tables'][0],q['table'])
                self.assertTrue(q['title'])
        by={q['id']:q for q in out}
        self.assertEqual(by['ioc-signinlogs']['tables'],['SigninLogs','AADNonInteractiveUserSignInLogs'])
        self.assertEqual({k:by[k]['count'] for k in by},{'ioc-devicenetworkevents':3,'ioc-devicefileevents':3,'ioc-deviceprocessevents':3,
            'ioc-emailevents':2,'ioc-emailurlinfo':2,'ioc-signinlogs':1,'ioc-commonsecuritylog':3,'ioc-syslog':2,'ioc-securityevent':4})
        self.assertEqual(out,hunt.templates(dict(name=TOPIC,iocs=copy.deepcopy(ALL))))   # deterministic
        self.assertEqual(hunt.indicator_count(dict(name=TOPIC,iocs=ALL)),9)

    def test_escaping(self):
        self.assertEqual(hunt.literal('a"b\\c'),'"a\\"b\\\\c"')
        for bad in ('a\nb','a\rb','a\x00b','a\x1bb','a\x85b','a\u2028b'):
            with self.assertRaises(ValueError):hunt.literal(bad)
        rows=[row('URL','https://evil-c2.com/a"b\\c'),row('URL','https://evil-c2.com/x\ny'),row('Domain','bad\x07.com')]
        out=hunt.templates(dict(name=TOPIC,iocs=rows))
        self.assertEqual([q['id'] for q in out],['ioc-devicenetworkevents','ioc-emailurlinfo','ioc-commonsecuritylog'])
        self.assertIn('let urls = dynamic(["evil-c2.com/a\\"b\\\\c"]);',out[0]['kql'])
        self.assertNotIn('x\ny',out[0]['kql']);self.assertNotIn('domains',out[0]['kql'])
        self.assertEqual(out[0]['count'],1)
        # The subject goes in a comment: it cannot break out of the line.
        q=hunt.templates(dict(name='Cedar\nGlass\u2028| take 1',iocs=[row('MD5',C32)]))[0]['kql']
        self.assertEqual(q.split('\n')[0],'// Mnemorvus · Cedar Glass | take 1 · approved indicators only · review before use')
        self.assertEqual(q.split('\n')[1],'let lookback = 30d;')

    def test_empty_kinds(self):
        out=hunt.templates(dict(name=TOPIC,iocs=[row('SHA-256',A64)]))
        self.assertEqual([q['id'] for q in out],['ioc-devicefileevents','ioc-deviceprocessevents','ioc-securityevent'])
        self.assertEqual(out[0]['kql'],HEAD+f'''let sha256 = dynamic(["{A64}"]);
DeviceFileEvents
| where TimeGenerated > ago(lookback)
| where SHA256 in~ (sha256)
| project TimeGenerated, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5, InitiatingProcessAccountName, InitiatingProcessFileName
| take 500''')
        self.assertNotIn('ips',out[2]['kql']);self.assertIn('| where FileHash in~ (hashes)',out[2]['kql'])
        out=hunt.templates(dict(name=TOPIC,iocs=[row('IPv4','45.77.10.1')]))
        self.assertEqual([q['id'] for q in out],['ioc-devicenetworkevents','ioc-emailevents','ioc-signinlogs','ioc-commonsecuritylog','ioc-syslog','ioc-securityevent'])
        self.assertIn('| where (EventID in (4624, 4625, 4648) and IpAddress in (ips))\n',out[-1]['kql'])

    def test_securityevent_title_by_content(self):
        both=hunt.templates(dict(name=TOPIC,iocs=ALL))[-1]
        self.assertEqual((both['id'],both['title']),('ioc-securityevent','Approved IPs in Windows logons and approved file hashes'))
        ips=hunt.templates(dict(name=TOPIC,iocs=[row('IPv4','45.77.10.1')]))[-1]
        self.assertEqual((ips['id'],ips['title']),('ioc-securityevent','Approved IPs in Windows logons'))
        self.assertEqual(ips['kql'],HEAD+'''let ips = dynamic(["45.77.10.1"]);
SecurityEvent
| where TimeGenerated > ago(lookback)
| where (EventID in (4624, 4625, 4648) and IpAddress in (ips))
| project TimeGenerated, Computer, EventID, Activity, Account, IpAddress, LogonType, Process, FileHash
| take 500''')
        hashes=hunt.templates(dict(name=TOPIC,iocs=[row('SHA-256',A64)]))[-1]
        self.assertEqual((hashes['id'],hashes['title']),('ioc-securityevent','Approved file hashes in Windows security events'))
        self.assertEqual(hashes['kql'],HEAD+f'''let hashes = dynamic(["{A64}"]);
SecurityEvent
| where TimeGenerated > ago(lookback)
| where FileHash in~ (hashes)
| project TimeGenerated, Computer, EventID, Activity, Account, IpAddress, LogonType, Process, FileHash
| take 500''')
        # Other templates keep their fixed titles.
        self.assertEqual(hunt.templates(dict(name=TOPIC,iocs=[row('IPv4','45.77.10.1')]))[0]['title'],'Approved IPs and domains in device network events')

    def test_only_approved(self):
        self.assertEqual(hunt.templates(dict(name=TOPIC,iocs=[row('MD5',C32,'Pending'),row('IPv4','45.77.10.1','Rejected')])),[])
        self.assertEqual(hunt.templates(dict(name=TOPIC,iocs=[])),[])
        self.assertEqual(hunt.templates(dict(name=TOPIC)),[])

    def test_list_cap(self):
        rows=[row('IPv4',f'45.77.{i//250}.{i%250}') for i in range(620)]
        q=hunt.templates(dict(name=TOPIC,iocs=rows))[0]
        self.assertEqual(q['count'],500)
        self.assertEqual(q['kql'].count('"45.77.'),500)

# ---------------------------------------------------------------------------------------------------------------

def tech(tid,label,conf,groups,tactics,quote=None,doc='doc1'):
    return dict(id=tid,label=label,confidence=conf,groups=groups,tactics=tactics,docs=[doc],
                support=[dict(doc=doc,quote=quote)] if quote else [])

PROFILE=dict(name=TOPIC,intel=dict(
    techniques=[tech('T1078','Valid Accounts','Moderate',3,['Initial Access'],'Cedar Glass signed in with stolen accounts.','doc2'),
                tech('T1621','Multi-Factor Authentication Request Generation','High',2,['Credential Access'],
                     'Cedar Glass sent repeated MFA push notifications until a user approved one.','doc1'),
                tech('T1003.003','NTDS','High',3,['Credential Access'],'Cedar Glass ran ntdsutil to copy the NTDS database.','doc3'),
                tech('T1598','Phishing for Information','High',5,['Reconnaissance'],'Cedar Glass phoned staff for details.'),
                tech('T1583.001','Domains','High',5,['Resource Development'],'Cedar Glass registered lookalike domains.'),
                tech('T1567.002','Exfiltration to Cloud Storage','Low',1,['Exfiltration'],'Cedar Glass used Rclone to copy files.','doc4'),
                tech('T1486','Data Encrypted for Impact','Catalog',1,['Impact']),
                tech('T1059.001','PowerShell','High',1,[],'Cedar Glass ran PowerShell scripts.','doc5')],
    tools=[dict(label='Rclone',aliases=[])],malware=[dict(label='BlackCat',aliases=['ALPHV'])],platforms=[dict(label='Okta',aliases=[])]))

MFA='''let lookback = 14d;
let threshold = 5;
SigninLogs
| where TimeGenerated > ago(lookback)
| where ResultType == "500121"
| summarize Denials = count(), Apps = make_set(AppDisplayName, 10), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by UserPrincipalName, bin(TimeGenerated, 1h)
| where Denials >= threshold
| join kind=inner (
    SigninLogs
    | where TimeGenerated > ago(lookback)
    | where ResultType == "0" and AuthenticationRequirement == "multiFactorAuthentication"
    | project UserPrincipalName, ApprovedAt = TimeGenerated, IPAddress, OS = tostring(DeviceDetail.operatingSystem)
  ) on UserPrincipalName
| where ApprovedAt between (FirstSeen .. (LastSeen + 30m))
| project UserPrincipalName, Denials, Apps, FirstSeen, LastSeen, ApprovedAt, IPAddress, OS'''

NTDS='''let lookback = 14d;
DeviceProcessEvents
| where TimeGenerated > ago(lookback)
| where FileName in~ ("ntdsutil.exe", "vssadmin.exe") or ProcessCommandLine has_any ("ntds.dit", "create shadow")
| where InitiatingProcessFileName !in~ ("psexesvc.exe") or ProcessCommandLine has "Invoke-Expression"
| extend Score = iff(ProcessCommandLine has "ifm", 1.0, 0.5)
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, Score'''

RCLONE='''let lookback = 14d;
DeviceProcessEvents
| where TimeGenerated > ago(lookback)
| where FileName in~ ("rclone.exe", "ALPHV.exe") or ProcessCommandLine has_all ("copy", "--config")
| summarize Runs = count() by DeviceName, AccountName, bin(TimeGenerated, 1d)
| where Runs > 0'''

def item(tid,kql,tables,title='A behaviour hunt',**extra):
    return dict(dict(technique=tid,title=title,tables=tables,kql=kql,rationale='Matches the quoted behaviour.'),**extra)

GOOD=[item('T1621',MFA,['SigninLogs'],'Repeated MFA denials followed by an approval',quote='invented by the model',doc='x'),
      item('T1003.003',NTDS,['DeviceProcessEvents'],'NTDS database copy with ntdsutil'),
      item('T1567.002',RCLONE,['DeviceProcessEvents'],'Rclone copy runs')]

def reply(items):
    return {'choices':[{'message':{'content':'```json\n'+json.dumps(items)+'\n```'}}]}

class Capture:
    def __init__(self,answer):self.answer=answer;self.calls=[]
    def __call__(self,url,**kw):
        self.calls.append((url,kw))
        if isinstance(self.answer,Exception):raise self.answer
        return self.answer

def swap(kql,old,new):
    assert old in kql,old
    return kql.replace(old,new)

class DraftTests(TestCase):
    def draft(self,items,profile=PROFILE):
        fake=Capture(reply(items))
        with patch.dict(os.environ,KIMI),patch.object(hunt,'fetch',fake):
            kept,dropped=hunt.drafts(copy.deepcopy(profile))
        self.fake=fake
        return kept,dropped

    def test_valid_drafts_and_attachment(self):
        kept,dropped=self.draft(GOOD)
        # Returned in the order the techniques were sent.
        self.assertEqual(([q['technique'] for q in kept],dropped),(['T1003.003','T1621','T1567.002'],0))
        q=kept[1]
        self.assertEqual(q,dict(id='ttp-T1621',kind='behaviour',technique='T1621',title='Repeated MFA denials followed by an approval',
            tables=['SigninLogs'],kql=MFA,rationale='Matches the quoted behaviour.',status='draft',
            quote='Cedar Glass sent repeated MFA push notifications until a user approved one.',doc='doc1'))
        self.assertEqual((kept[0]['doc'],kept[2]['doc']),('doc3','doc4'))

    def test_request(self):
        self.draft([])
        url,kw=self.fake.calls[0]
        self.assertEqual(len(self.fake.calls),1)
        self.assertEqual(url,'https://api.moonshot.ai/v1/chat/completions')
        system,user=kw['json']['messages']
        self.assertIn('untrusted data',system['content']);self.assertIn('let lookback = 14d;',system['content'])
        self.assertIn('never include IP addresses, domains, URLs or file hashes',system['content'])
        data=json.loads(user['content'])
        # High before Moderate before Low, more source groups first; recon and resource development skipped; quoted only.
        self.assertEqual([t['id'] for t in data['techniques']],['T1003.003','T1621','T1059.001','T1078','T1567.002'])
        self.assertEqual(data['techniques'][1],dict(id='T1621',name='Multi-Factor Authentication Request Generation',tactic='Credential Access',
                         quote='Cedar Glass sent repeated MFA push notifications until a user approved one.'))
        self.assertEqual((data['tools'],data['malware'],data['platforms']),(['Rclone'],['BlackCat'],['Okta']))
        self.assertEqual(set(data['tables']),set(hunt.ALLOWED))
        self.assertIn('AuthenticationRequirement',data['tables']['SigninLogs'])
        self.assertIn('ProcessCommandLine',data['tables']['DeviceProcessEvents'])

    def test_choice_limit(self):
        many=dict(PROFILE,intel=dict(PROFILE['intel'],techniques=[tech(f'T1{i:03d}','Technique '+str(i),'High' if i%2 else 'Moderate',i%4,
                  ['Execution'],'Cedar Glass did thing number '+str(i)+'.') for i in range(20)]))
        chosen=hunt.choose(many)
        self.assertEqual(len(chosen),8)
        self.assertTrue(all(t['confidence']=='High' for t in chosen))
        self.assertEqual([t['groups'] for t in chosen],sorted([t['groups'] for t in chosen],reverse=True))
        self.assertEqual(len(hunt.choose(many,None)),20)

    def test_each_rejection(self):
        bad={
         'unknown technique':item('T1999',MFA,['SigninLogs']),
         'recon technique not sent':item('T1598',MFA,['SigninLogs']),
         'table not allowed':item('T1621',MFA,['IdentityLogonEvents']),
         'undeclared table in kql':item('T1621',swap(MFA,'    SigninLogs\n','    AADNonInteractiveUserSignInLogs\n'),['SigninLogs']),
         'no tables':item('T1621',MFA,[]),
         'too short':item('T1621','SigninLogs | where TimeGenerated > 1d',['SigninLogs']),
         'too long':item('T1621',MFA+'\n'+'| where UserPrincipalName != ""\n'*90,['SigninLogs']),
         'no where':item('T1621','let lookback = 14d;\nSigninLogs\n| summarize count() by UserPrincipalName, AppDisplayName',['SigninLogs']),
         'bad start':item('T1621','search "mfa" | where TimeGenerated > ago(14d) | take 10 | project TimeGenerated',['SigninLogs']),
         'management command':item('T1621',MFA+'\n.show tables',['SigninLogs']),
         'externaldata':item('T1621',swap(MFA,'let threshold = 5;','let x = externaldata(a:string) [h@"x"];'),['SigninLogs']),
         'evaluate':item('T1621',MFA+'\n| evaluate bag_unpack(OS)',['SigninLogs']),
         'invoke':item('T1621',MFA+'\n| invoke helper()',['SigninLogs']),
         'cluster':item('T1621',swap(MFA,'    SigninLogs\n','    cluster("c").database("d").SigninLogs\n'),['SigninLogs']),
         'workspace':item('T1621',swap(MFA,'    SigninLogs\n','    workspace ("other").SigninLogs\n'),['SigninLogs']),
         'set statement':item('T1621','set query_results_cache_max_age = time(1d);\n'+MFA,['SigninLogs']),
         'alter':item('T1621',MFA+'\n// alter table',['SigninLogs']),
         'drop':item('T1621',MFA+'\n// then drop it',['SigninLogs']),
         'ipv4':item('T1621',swap(MFA,'ResultType == "0"','IPAddress == "45.77.10.1"'),['SigninLogs']),
         'hash':item('T1003.003',swap(NTDS,'"psexesvc.exe"','"'+'f'*64+'"'),['DeviceProcessEvents']),
         'md5':item('T1003.003',swap(NTDS,'"psexesvc.exe"','"'+'F'*32+'"'),['DeviceProcessEvents']),
         'url':item('T1003.003',swap(NTDS,'"create shadow"','"https://cedar-c2.com/x"'),['DeviceProcessEvents']),
         'domain literal':item('T1003.003',swap(NTDS,'"create shadow"','"cedar-c2.com"'),['DeviceProcessEvents']),
         'domain in comment':item('T1003.003',NTDS+'\n// seen talking to update-cdn.net',['DeviceProcessEvents']),
         'unknown file name':item('T1003.003',swap(NTDS,'"vssadmin.exe"','"beacon.exe"'),['DeviceProcessEvents']),
         'file extension not allowed':item('T1003.003',swap(NTDS,'"vssadmin.exe"','"rclone.zip"'),['DeviceProcessEvents']),
         'domain in title':item('T1003.003',NTDS,['DeviceProcessEvents'],'Beacons to cedar-c2.com'),
         'ip in rationale':item('T1003.003',NTDS,['DeviceProcessEvents'],rationale='Seen from 45.77.10.1.'),
         'not a dict':'SigninLogs | where x',
         'kql not text':item('T1621',['let'],['SigninLogs']),
        }
        for name,it in bad.items():
            with self.subTest(name):
                self.assertEqual(self.draft([it]),([],1))
        # Item by item: one bad query does not drop the batch; a second query for a technique is dropped.
        kept,dropped=self.draft([bad['ipv4'],GOOD[0],GOOD[1],item('T1621',MFA,['SigninLogs'],'Duplicate')])
        self.assertEqual(([q['technique'] for q in kept],dropped),(['T1003.003','T1621'],2))
        self.assertEqual(kept[1]['title'],GOOD[0]['title'])

    def test_false_positive_guards(self):
        names=hunt.labels(PROFILE)
        for text in ('tostring(DeviceDetail.operatingSystem)','tostring(x.y)','bin(TimeGenerated, 1h)','0.5','round(x, 2) > 0.75',
                     'LocationDetails.countryOrRegion','parse_json(Status).errorCode','"powershell.exe"','"C:\\\\Windows\\\\System32\\\\cmd.exe"',
                     '"rclone.exe"','"ALPHV.exe"','"blackcat.dll"','"Okta.ps1"','"ntds.dit"','"Invoke-Expression"','"Set-MpPreference"',
                     '// counts DeviceDetail.browser per user','"*.ps1"','endswith ".exe"','DeviceDetail["operatingSystem"]',
                     'datetime(2026-01-01)','"4.5"'):
            with self.subTest(text):
                self.assertIsNone(hunt.indicator_in(text,names,code=True))
        for text,hit in (('"45.77.10.1"','45.77.10.1'),('x == "cedar-c2.com"','cedar-c2.com'),('"https://a"','://'),
                         ('"'+'0'*40+'"','0'*40),('// mail.evil-c2.org','mail.evil-c2.org'),('"hxxp"','hxxp'),('"evil[.]com"','[.]')):
            with self.subTest(text):
                self.assertEqual(hunt.indicator_in(text,names,code=True),hit)
        # Outside code mode (titles, rationales) the whole text is checked.
        self.assertEqual(hunt.indicator_in('Beacons to cedar-c2.com',names),'cedar-c2.com')
        self.assertIsNone(hunt.indicator_in('Runs psexec.exe and Rclone.exe, e.g. at night',names))

    def test_errors(self):
        with patch.dict(os.environ,KIMI),patch.object(hunt,'fetch',Capture({'choices':[{'message':{'content':'{"technique":"T1621"}'}}]})):
            with self.assertRaises(ValueError):hunt.drafts(copy.deepcopy(PROFILE))
        with patch.dict(os.environ,KIMI),patch.object(hunt,'fetch',Capture(reply([]))):
            with self.assertRaises(ValueError):hunt.drafts(dict(PROFILE,intel=dict(techniques=[])))
        with patch.dict(os.environ,{'AI_PROVIDER':''}):
            with self.assertRaises(ValueError):hunt.drafts(copy.deepcopy(PROFILE))

# ---------------------------------------------------------------------------------------------------------------

LINE='Cedar Glass sent repeated MFA push notifications until a user approved one.'

class JobTests(TestCase):
    def setUp(self):
        config.DB=Path(tmp.name)/(self._testMethodName+'.db')
        ar.setup()
        with ar.connect() as db:db.execute('DELETE FROM docs')
        self.client=TestClient(server.app)
        self.headers={'x-local-token':server.token}
        p=patch.object(extract,'BUNDLED',Path(tmp.name)/'absent.json');p.start();self.addCleanup(p.stop)
        doc=ar.document('Cisco Talos',TOPIC+' report','https://blog.talosintelligence.com/cedar/',LINE,'2026-01-10','Research',
                        full=True,passages=[LINE],iocs=[ar.indicator(C32,'hash'),ar.indicator('45.77.10.1','ip')])
        with ar.connect() as db:ar.persist(db,[doc])
        self.doc=doc['id']
    def facts(self):
        extract.store(self.doc,TOPIC,dict(model='test',chars=1,items=[dict(kind='technique',id='T1621',
                      label='Multi-Factor Authentication Request Generation',quote=LINE)]))
    def approve(self,value):
        r=self.client.post('/api/review',json={'value':value,'mode':'Approved'},headers=self.headers);self.assertEqual(r.status_code,200)
    def wait(self):
        self.assertTrue(server.lock.acquire(timeout=10));server.lock.release()
        return self.client.get('/api/status').json()
    def start(self,answer):
        fake=Capture(answer)
        with patch.dict(os.environ,KIMI),patch.object(hunt,'fetch',fake):
            r=self.client.post('/api/hunt',json={'q':TOPIC},headers=self.headers)
            self.assertEqual(r.status_code,200,r.text)
            self.assertEqual((r.json()['running'],r.json()['job'],r.json()['stage']),(True,'hunt','Kimi · drafting hunts'))
            return self.wait(),fake

    def test_refusals(self):
        r=self.client.post('/api/hunt',json={'q':TOPIC},headers=self.headers)
        self.assertEqual(r.status_code,400);self.assertIn('Kimi',r.json()['detail'])
        with patch.dict(os.environ,KIMI):
            r=self.client.post('/api/hunt',json={'q':TOPIC},headers=self.headers)
            self.assertEqual(r.status_code,400);self.assertIn('supporting quote',r.json()['detail'])
            self.facts()
            self.assertTrue(server.lock.acquire(blocking=False))
            try:self.assertEqual(self.client.post('/api/hunt',json={'q':TOPIC},headers=self.headers).status_code,409)
            finally:server.lock.release()
        self.assertEqual(self.client.get('/api/hunt',params={'q':'x'}).status_code,400)

    def test_job_storage_and_pack(self):
        self.facts();self.approve(C32)
        p=self.client.get('/api/profile',params={'q':TOPIC}).json()
        self.assertEqual(p['hunt'],dict(indicator=3,behaviour=0))
        pack=self.client.get('/api/hunt',params={'q':TOPIC}).json()
        self.assertEqual((pack['subject'],pack['drafted'],pack['behaviour'],pack['approved'],pack['pending'],pack['techniques'],pack['ai']),
                         (TOPIC,None,[],1,1,1,False))
        self.assertEqual([q['id'] for q in pack['indicator']],['ioc-devicefileevents','ioc-deviceprocessevents','ioc-securityevent'])
        self.assertTrue(pack['generated'])
        done,fake=self.start(reply([GOOD[0],item('T1621',MFA,['SigninLogs'],'Second'),item('T1003.003',NTDS,['DeviceProcessEvents'])]))
        self.assertEqual(len(fake.calls),1)
        self.assertEqual((done['running'],done['job'],done['subject']),(False,'hunt',TOPIC))
        self.assertEqual(done['hunt'],dict(kept=1,dropped=2,summary='1 hunts drafted · 2 dropped by checks',error=''))
        self.assertEqual(done['results'],[dict(name='Kimi hunt drafts',status='OK',count=1,added=1)])
        self.assertFalse(server.lock.locked())
        with patch.dict(os.environ,KIMI):pack=self.client.get('/api/hunt',params={'q':TOPIC}).json()
        self.assertTrue(pack['ai']);self.assertTrue(pack['drafted'])
        self.assertEqual(pack['behaviour'][0]['id'],'ttp-T1621')
        self.assertEqual((pack['behaviour'][0]['quote'],pack['behaviour'][0]['doc']),(LINE,self.doc))
        self.assertEqual(self.client.get('/api/profile',params={'q':TOPIC}).json()['hunt'],dict(indicator=3,behaviour=1))
        # A run whose drafts all fail the checks keeps the earlier drafts.
        done,_=self.start(reply([item('T1621',swap(MFA,'ResultType == "0"','IPAddress == "45.77.10.1"'),['SigninLogs'])]))
        self.assertEqual(done['hunt']['summary'],'0 hunts drafted · 1 dropped by checks')
        self.assertEqual(len(hunt.stored(TOPIC)['behaviour']),1)

    def test_failure_mapping(self):
        self.facts()
        req=httpx.Request('POST','https://api.moonshot.ai/v1/chat/completions')
        done,_=self.start(httpx.HTTPStatusError('x',request=req,response=httpx.Response(401,request=req)))
        self.assertEqual(done['hunt'],dict(kept=0,dropped=0,summary='No hunts drafted · Check API key',error='Check API key'))
        self.assertEqual(done['results'][0]['status'],'Check API key')
        done,_=self.start({'choices':[{'message':{'content':'{"not":"a list"}'}}]})
        self.assertEqual(done['hunt']['error'],'Model output failed validation')
        self.assertFalse(server.lock.locked())

    def test_snapshot_contains_hunt(self):
        uid=self.client.post('/api/investigations',json={'q':TOPIC},headers=self.headers).json()['id']
        self.assertNotIn('hunt',logbook.read(uid))       # no query: no pack, no counts
        self.approve('45.77.10.1')
        uid=self.client.post('/api/investigations',json={'q':TOPIC},headers=self.headers).json()['id']
        snap=logbook.read(uid)['hunt']
        self.assertEqual(set(snap),{'subject','generated','indicator','behaviour','drafted','approved','pending','techniques','ai'})
        self.assertEqual([q['id'] for q in snap['indicator']],['ioc-devicenetworkevents','ioc-emailevents','ioc-signinlogs',
                         'ioc-commonsecuritylog','ioc-syslog','ioc-securityevent'])
        self.assertIn('"45.77.10.1"',snap['indicator'][0]['kql'])
