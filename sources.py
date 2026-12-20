"""Bounded, public CTI retrieval. No unrestricted URL fetches or sample downloads."""
import ipaddress
import catalog
import analysis21
import pdf_reader
import archive
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit, urljoin, quote
import httpx
from lxml import etree, html
from archive import clean, document, indicator, match, normalized

ATTACK='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
OTX='https://otx.alienvault.com/api/v1'
RANSOM='https://www.ransomlook.io/api'
FEEDS=catalog.FEEDS
PUBLISHERS={h:pair[0] for h,pair in catalog.HOSTS.items()}

EXTRA={
 'socradar.io':('SOCRadar',('/blog/',)),
 'socprime.com':('SOC Prime',('/active-threats/',)),
 'cybelangel.com':('CybelAngel',('/blog/',)),
 'cyble.com':('Cyble',('/threat-actor-profiles/','/blog/')),
 'fortra.com':('Fortra',('/blog/',)),
 'bitdefender.com':('Bitdefender',('/en-us/blog/businessinsights/',)),
 'comparitech.com':('Comparitech',('/news/',)),
 'theregister.com':('The Register',('/a/','/security/')),
}
for domain,(brand,_) in EXTRA.items():
    PUBLISHERS[domain]=PUBLISHERS['www.'+domain]=brand

def canonical(url):
    u=urlsplit(url)
    if u.hostname in ('www.cert-in.org.in','cert-in.org.in') and u.path=='/s2cMainServlet': return 'https://www.cert-in.org.in/s2cMainServlet?'+catalog.cert_query(url)
    if u.hostname in ('bleepingcomputer.com','www.bleepingcomputer.com'):return 'https://www.bleepingcomputer.com'+u.path.rstrip('/')+'/'
    if u.path.lower().endswith('.pdf'): return url.split('?')[0].split('#')[0]
    h=u.hostname.removeprefix('www.')
    if h not in EXTRA: return url.split('?')[0].split('#')[0]
    if h=='theregister.com' and u.path.endswith('/5306754'): return 'https://www.theregister.com/a/5306754'
    host=('www.' if h in ('fortra.com','bitdefender.com','comparitech.com','theregister.com') else '')+h
    suffix='/' if h in ('cyble.com','socradar.io','cybelangel.com','socprime.com','comparitech.com') else ''
    return 'https://'+host+u.path.rstrip('/')+suffix

# Public site search, only on an explicit user request. No arbitrary destinations.
SEARCH_SITES=('socradar.io','cyble.com','cybelangel.com','socprime.com','thedfirreport.com','unit42.paloaltonetworks.com','securelist.com','research.checkpoint.com')
def discover(host,topic):
    if host not in SEARCH_SITES: raise ValueError('Unknown publisher')
    data=fetch('https://'+host+'/wp-json/wp/v2/search',
        params={'search':topic,'per_page':10,'type':'post'},cap=1_000_000)
    if not isinstance(data,list): raise ValueError('Publisher search not available')
    candidates=[]
    for item in data:
        url=item.get('url','')
        if not approved(url) or urlsplit(url).hostname.removeprefix('www.')!=host: continue
        title=clean(item.get('title'))
        if not match(title+' '+urlsplit(url).path,[topic]): continue
        candidates.append(canonical(url))
    return list(dict.fromkeys(candidates))[:2]

class NoKey(Exception): pass

def key(name):
    k=os.getenv(name)
    if not k: raise NoKey(name)
    return k

def approved(url): return catalog.safe_url(url,EXTRA)

def kimi_body(messages,max_tokens=16000):
    """Request body for Kimi. K3 models always reason, default to maximum effort and count reasoning against max_tokens."""
    model=os.getenv('KIMI_MODEL') or 'kimi-k3.1-pro'
    body={'model':model,'messages':messages,'max_tokens':max_tokens}
    effort=os.getenv('KIMI_REASONING_EFFORT','low' if model.startswith('kimi-k3') else '').strip().lower()
    if effort in ('low','high','max'):body['reasoning_effort']=effort
    return body

def kimi_text(resp):
    choice=resp['choices'][0]
    text=(choice['message'].get('content') or '').strip()
    if not text:raise ValueError('Empty model reply' if choice.get('finish_reason')!='length' else 'Model output limit reached')
    return text

def json_list(text):
    """Read a JSON array from a model reply. Keeps the complete objects of an array that was cut off."""
    text=re.sub(r'^\x60{3}(?:json)?\s*|\s*\x60{3}$','',text.strip())
    try:return json.loads(text)
    except ValueError:pass
    start=text.find('[')
    if start<0:raise ValueError('Unexpected content')
    try:return json.JSONDecoder().raw_decode(text[start:])[0]
    except ValueError:pass
    out=[];i=start+1;dec=json.JSONDecoder()
    while True:
        while i<len(text) and text[i] in ' \r\n\t,':i+=1
        if i>=len(text) or text[i]!='{':break
        try:item,i2=dec.raw_decode(text[i:])
        except ValueError:break
        out.append(item);i+=i2
    if not out:raise ValueError('Unexpected content')
    return out

def fetch(url, *, raw=False, public=False, cap=10_000_000, **kw):
    method='POST' if 'json' in kw or 'data' in kw else 'GET'
    with httpx.Client(timeout=httpx.Timeout(300 if url.startswith('https://api.moonshot.ai/') else 40,connect=8),trust_env=False,
                      headers={'User-Agent':'Mnemorvus/2.3 personal CTI research'}) as client:
        for _ in range(4):
            if public and not approved(url): raise ValueError('Publisher not allowed')
            with client.stream(method,url,**kw) as resp:
                if resp.is_redirect and public:
                    url=urljoin(url,resp.headers['location'])
                    continue
                resp.raise_for_status()
                buf=bytearray()
                for b in resp.iter_bytes(65536):
                    buf.extend(b)
                    if len(buf)>cap: raise ValueError('Response exceeds size limit')
                return bytes(buf) if raw else json.loads(buf)
    raise ValueError('Too many redirects')

def day(s):
    s=clean(s)
    if not s: return ''
    try:
        try: t=datetime.fromisoformat(s.replace('Z','+00:00'))
        except ValueError: t=parsedate_to_datetime(s)
        return (t.astimezone(timezone.utc) if t.tzinfo else t).date().isoformat()
    except (TypeError,ValueError,OverflowError): return ''

def parse_attack(bundle):
    objects={x['id']:x for x in bundle['objects'] if not x.get('revoked') and not x.get('x_mitre_deprecated')}
    groups={}
    for uid,x in objects.items():
        if x['type']!='intrusion-set': continue
        ref=next((r for r in x.get('external_references',[]) if r.get('source_name')=='mitre-attack'),{})
        gid=ref.get('external_id','')
        if not re.fullmatch(r'G\d{4,}',gid): continue
        desc=re.sub(r'\[([^\]]+)\]\([^)]+\)',r'\1',x.get('description',''))
        groups[uid]=document('MITRE ATT&CK',x['name'],f'https://attack.mitre.org/groups/{gid}/',
                 desc,day(x.get('modified')),'Profile',external=gid,relations=[],
                 aliases=[s for s in x.get('aliases',[]) if normalized(s)!=normalized(x['name'])],
                 references=[r['url'] for r in x.get('external_references',[]) if r.get('url','').startswith('https://')][:50])
    for x in objects.values():
        if x['type']!='relationship': continue
        a,b=x['source_ref'],x['target_ref']
        if x['relationship_type']=='attributed-to': a,b=b,a
        elif x['relationship_type']!='uses': continue
        if a not in groups or b not in objects: continue
        obj=objects[b]
        kind={'attack-pattern':'Technique','tool':'Tool','malware':'Malware','campaign':'Campaign'}.get(obj['type'])
        if kind:
            eid=next((r['external_id'] for r in obj.get('external_references',[]) if r.get('external_id')),'')
            pair=[kind,(eid+' · ' if eid else '')+obj['name']]
            if pair not in groups[a]['relations']: groups[a]['relations'].append(pair)
            refs=groups[a]['references']
            for record in x.get('external_references',[]):
                ref=record.get('url','')
                if len(refs)<120 and approved(ref) and ref not in refs:refs.append(ref)
    if not groups: raise ValueError('No ATT&CK group records')
    return list(groups.values())

TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation',
         'Defense Evasion','Stealth','Defense Impairment','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact']

def parse_techniques(bundle):
    """Enterprise technique dictionary: {'T1566.004':{'name':...,'tactics':[...]}} in kill-chain order."""
    out={}
    for x in bundle['objects']:
        if x.get('type')!='attack-pattern' or x.get('revoked') or x.get('x_mitre_deprecated'): continue
        tid=next((r.get('external_id','') for r in x.get('external_references',[]) if r.get('source_name')=='mitre-attack'),'')
        if not re.fullmatch(r'T\d{4}(?:\.\d{3})?',tid) or not x.get('name'): continue
        phases={p.get('phase_name') for p in x.get('kill_chain_phases',[]) if p.get('kill_chain_name')=='mitre-attack'}
        known={t.lower().replace(' ','-'):t for t in TACTICS}
        # ATT&CK renames and adds tactics between releases. Keep an unknown one under its own name.
        extra=sorted(p.replace('-',' ').title() for p in phases if p and p not in known)
        out[tid]=dict(name=x['name'],tactics=[t for k,t in known.items() if k in phases]+extra)
    return out

def attack():
    bundle=fetch(ATTACK,cap=120_000_000)
    docs=parse_attack(bundle)
    techniques=parse_techniques(bundle)
    if techniques:
        with archive.connect() as db:
            db.execute("INSERT OR REPLACE INTO state VALUES ('attack-techniques',?)",(json.dumps(techniques),))
    return docs

def parse_posts(data):
    if isinstance(data,dict):
        inner=data.get('posts',data.get('data',data.get('results')))
        if inner is None and all(isinstance(v,list) for v in data.values()):
            inner=[p for group in data.values() for p in group]
        data=inner
    if isinstance(data,list) and len(data)==1 and isinstance(data[0],list): data=data[0]
    if not isinstance(data,list): raise ValueError('Unrecognized posts response')
    docs=[]
    for p in data:
        if not isinstance(p,dict): continue
        name=clean(p.get('group_name') or p.get('group'),100)
        title=clean(p.get('post_title') or p.get('victim'),200)
        date=day(p.get('discovered') or p.get('date'))
        if name and title:
            docs.append(document('RansomLook',name+' · '+title,
                     RANSOM+'/group/'+quote(name.lower(),safe=''),
                     'A tracker recorded a public victim claim by '+name+'. The incident and its scope remain unverified.',
                     date,'Claim',subject=name,key=title+'|'+date))
    if data and not docs: raise ValueError('Missing post fields')
    return docs

def posts():
    return parse_posts(fetch(RANSOM+'/posts',params={'days':7},public=False))

def parse_feed(label,buf):
    tree=etree.fromstring(buf,parser=etree.XMLParser(no_network=True,resolve_entities=False))
    if etree.QName(tree).localname not in ('rss','feed','RDF'): raise ValueError('Unexpected XML')
    docs=[]
    for item in tree.xpath('//*[local-name()="item" or local-name()="entry"]')[:60]:
        def field(k): return item.xpath('string(./*[local-name()="'+k+'"][1])')
        url=(field('link') or item.xpath('string(./*[local-name()="link"]/@href)')).strip()
        if not approved(url) or PUBLISHERS[urlsplit(url).hostname]!=label: continue
        desc=clean(re.sub('<[^>]*>',' ',field('description') or field('summary')),700)
        docs.append(document(PUBLISHERS[urlsplit(url).hostname],field('title'),canonical(url),desc,day(field('pubDate') or field('published') or field('updated')),'Headline'))
    if not docs: raise ValueError('No supported feed entries')
    return docs

class Entries(list):
    """Feed entries. `archived` holds the capture date when the feed was read from the Internet Archive."""
    archived=''
    def keep(self,test):
        out=Entries(d for d in self if test(d));out.archived=self.archived
        return out

def feed_entries(name,url,data):
    if name in catalog.INDEX_PAGES or b'<html' in data[:1200].lower():
        root=html.fromstring(data,parser=html.HTMLParser(encoding='utf-8',no_network=True))
        entries={}
        for a in root.xpath('//a[@href]'):
            link=urljoin(url,a.get('href'))
            if not approved(link) or PUBLISHERS[urlsplit(link).hostname]!=name: continue
            link=canonical(link)
            if name=='CERT-In' and 'VLCODE=' not in link and not link.lower().endswith('.pdf'):continue
            if link==canonical(url): continue
            title=clean(a.text_content(),300)
            if len(title)<15:
                row=a.xpath('ancestor::tr[1]')
                if row:title=clean(row[0].text_content(),300)
            if len(title)<15:continue
            entries[link]=document(name,title,link,'Publisher index',category='Headline')
            if len(entries)>=60:break
        if not entries:raise ValueError('No supported index entries')
        return list(entries.values())
    return parse_feed(name,data)

def feed(name,budget=None):
    urls=list(dict.fromkeys([FEEDS[name],catalog.FALLBACK.get(name,FEEDS[name])]))
    errors=[]
    for url in urls:
        try:
            return feed_entries(name,url,fetch(url,public=True,raw=True,cap=4000000))
        except Exception as exc:
            errors.append(exc)
            if url!=urls[-1]:continue
            # The publisher refused every direct request. One archived copy of the main feed, once per collection.
            if not any(refused(e) for e in errors):raise
            primary=FEEDS[name]
            if not (budget or ArchiveBudget()).take(primary):raise
            try:
                data,when=archived(primary,4000000)
                out=Entries(feed_entries(name,primary,data))
            except Exception as miss:raise NoArchive(exc) from miss
            out.archived=when
            with archive.connect() as db:
                db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',('feed-archived-'+name,
                           json.dumps(dict(url=primary,archived=when,checked=archive.now()))))
            return out

# Internet Archive copies of public pages that refuse direct requests. Only web.archive.org is contacted.
ARCHIVE_HOST='web.archive.org'
ARCHIVE_HEADERS={'User-Agent':'Mnemorvus/2.3 personal CTI research',
                 'Accept':'text/html,application/xhtml+xml,application/pdf,application/xml;q=0.9,*/*;q=0.8',
                 'Accept-Language':'en-US,en;q=0.9'}
PAUSE=(2.0,4.0)          # seconds between attempts after a 5xx or timeout. Tests set these to zero.
ARCHIVE_LIMIT=6          # archive lookups per investigation or collection
MISS_SECONDS=86400       # a failed lookup is not repeated for this long
REFUSED=(401,403,429,451)
CHALLENGE=re.compile('just a moment|access denied|verify you are human|captcha',re.I)
CAPTURE=re.compile(r'/web/(\d{14})id_/(https?://.+)')
TOOLBAR=re.compile(rb'<!-- BEGIN WAYBACK TOOLBAR INSERT -->.*?<!-- END WAYBACK TOOLBAR INSERT -->',re.S|re.I)
WRAPPED=re.compile(rb'''((?:href|src)\s*=\s*["']?)(?:https?:)?(?://web\.archive\.org)?/web/\d{1,14}[a-z]{0,2}_?/(?=https?:)''',re.I)

class Blocked(ValueError):
    """The publisher answered with a challenge or access-denied page instead of the article."""
    def __init__(self):super().__init__('Access denied')

class ArchiveMiss(ValueError):pass

class NoArchive(ValueError):
    """The publisher refused the request and no archived copy was available. `cause` is the publisher's failure."""
    def __init__(self,cause):
        super().__init__('No archived copy')
        self.cause=cause

class ArchiveBudget:
    """At most one archive lookup per URL and `limit` lookups in all, for one investigation or collection."""
    def __init__(self,limit=None):
        self.limit=ARCHIVE_LIMIT if limit is None else limit
        self.tried=set();self.lock=threading.Lock()
    def take(self,url):
        with self.lock:
            if url in self.tried or len(self.tried)>=self.limit:return False
            self.tried.add(url);return True

def refused(exc):
    if isinstance(exc,Blocked):return True
    if isinstance(exc,httpx.HTTPStatusError):return exc.response.status_code in REFUSED
    return isinstance(exc,ValueError) and str(exc) in ['Publisher HTTP '+str(n) for n in REFUSED]

def wayback_get(url,cap):
    """One request to web.archive.org without following redirects. Returns (status, headers, body)."""
    with httpx.Client(timeout=httpx.Timeout(20,connect=8),trust_env=False,headers=ARCHIVE_HEADERS,follow_redirects=False) as client:
        with client.stream('GET',url) as resp:
            head={'location':resp.headers.get('location',''),'content-type':resp.headers.get('content-type','')}
            if resp.is_redirect or resp.status_code!=200:return resp.status_code,head,b''
            buf=bytearray()
            for b in resp.iter_bytes(65536):
                buf.extend(b)
                if len(buf)>cap:raise ValueError('Response exceeds size limit')
            return 200,head,bytes(buf)

def archive_error(body):
    """True for the Internet Archive's own error pages (offline, not archived)."""
    m=re.search(rb'<title[^>]*>(.*?)</title>',body[:30000],re.I|re.S)
    title=m.group(1).decode('utf8','replace') if m else ''
    if not re.search('Internet Archive|Wayback Machine',title,re.I):return False
    return bool(re.search('Offline|not archived|Hrm',title,re.I) or re.search(rb'Hrm\.|has not archived that URL',body[:30000]))

def archived(url,cap,kinds=None):
    """Latest Internet Archive capture of a URL that already passed the app's checks. Returns (bytes, 'YYYY-MM-DD')."""
    target='https://'+ARCHIVE_HOST+'/web/2id_/'+url
    original=(urlsplit(url).hostname or '').removeprefix('www.')
    for _ in range(6):
        u=urlsplit(target)
        if u.scheme!='https' or u.hostname!=ARCHIVE_HOST or u.port not in (None,443) or u.username is not None or u.password is not None:
            raise ArchiveMiss('Off-archive redirect')
        for attempt in range(3):
            try:
                status,head,body=wayback_get(target,cap)
            except httpx.TimeoutException:
                if attempt==2:raise ArchiveMiss('Archive timeout')
                time.sleep(PAUSE[min(attempt,len(PAUSE)-1)]);continue
            if status>=500:
                if attempt==2:raise ArchiveMiss('Archive unavailable')
                time.sleep(PAUSE[min(attempt,len(PAUSE)-1)]);continue
            break
        if status in (301,302,303,307,308):
            if not head.get('location'):raise ArchiveMiss('Archive redirect')
            target=urljoin(target,head['location'])
            continue
        if status!=200:raise ArchiveMiss('Not archived')
        m=CAPTURE.fullmatch(u.path+('?'+u.query if u.query else ''))
        if not m:raise ArchiveMiss('No capture date')
        try:when=datetime.strptime(m.group(1),'%Y%m%d%H%M%S').date().isoformat()
        except ValueError:raise ArchiveMiss('No capture date')
        if (urlsplit(m.group(2)).hostname or '').removeprefix('www.')!=original:raise ArchiveMiss('Capture of another site')
        if archive_error(body):raise ArchiveMiss('Archive error page')
        if kinds is not None:
            mime=head.get('content-type','').partition(';')[0].strip().lower()
            if mime not in kinds:raise ValueError('Unsupported document type')
            if (mime=='application/pdf')!=body.startswith(b'%PDF-'):raise ValueError('Document type mismatch')
            if mime!='application/pdf' and len(body)>4*1024**2:raise ValueError('Response exceeds size limit')
        return body,when
    raise ArchiveMiss('Too many redirects')

def _miss_key(url):return 'wayback-miss-'+archive.digest(url)

def archive_missed(url):
    with archive.connect() as db:
        row=db.execute('SELECT v FROM state WHERE k=?',(_miss_key(url),)).fetchone()
    if not row:return False
    try:at=datetime.fromisoformat(json.loads(row[0])['at'])
    except (ValueError,KeyError,TypeError):return False
    return (datetime.now(timezone.utc)-at).total_seconds()<MISS_SECONDS

def remember_miss(url):
    with archive.connect() as db:
        db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',(_miss_key(url),json.dumps(dict(url=url,at=archive.now()))))

def from_archive(url,exc,budget,parse,cap,kinds=None):
    """Called after a direct read failed with `exc`. Re-raises it unless the publisher refused the request
    and an archived copy can be read. The document keeps its original url and gains `archived`."""
    if not refused(exc):raise exc
    if archive_missed(url):raise NoArchive(exc) from exc
    if not (budget or ArchiveBudget()).take(url):raise exc
    try:
        data,when=archived(url,cap,kinds)
        if not data.startswith(b'%PDF-'):data=WRAPPED.sub(rb'\1',TOOLBAR.sub(b'',data))
        d=parse(data)
    except Exception as miss:
        remember_miss(url)
        raise NoArchive(exc) from miss
    remnant=re.compile(r'web\.archive\.org/web/',re.I)
    keep=[i for i,t in enumerate(d.get('passages',[])) if not remnant.search(t)]
    if d.get('passages') and keep and len(keep)<len(d['passages']):
        for k in ('passages','sections','page_map'):
            if isinstance(d.get(k),list) and len(d[k])==len(d['passages']):d[k]=[d[k][i] for i in keep]
    d['references']=[r for r in d.get('references',[]) if (urlsplit(r).hostname or '')!=ARCHIVE_HOST]
    d['iocs']=[i for i in d.get('iocs',[]) if 'archive.org' not in i['value'].lower()]
    d.update(url=url,archived=when)
    return d

def article(url,budget=None):
    if not approved(url): raise ValueError('Unsupported publication')
    url=canonical(url)
    source=PUBLISHERS[urlsplit(url).hostname]
    try:
        data=fetch(url,raw=True,public=True,cap=pdf_reader.MAX_BYTES)
        return parse_publication(url,data,source)
    except Exception as exc:
        return from_archive(url,exc,budget,lambda data:parse_publication(url,data,source),pdf_reader.MAX_BYTES)

NONARTICLE={'sidebar','related','featured','recent','popular','trending','newsletter','subscribe','promo','share','social',
            'breadcrumb','author-bio','comments','footer','menu','cta','banner'}
def outside(x,marked):
    """True when a block sits in a sidebar, related-posts list, promotion or similar non-article container."""
    for el in [x,*x.iterancestors()]:
        if el.tag in ('html','body'):return False
        # The main element and the outermost article are the content itself. Their classes often carry tag names.
        if el.tag=='main' or el.tag=='article' and not any(a.tag=='article' for a in el.iterancestors()):return False
        if el not in marked:
            words=' '.join([str(el.get('class') or ''),str(el.get('id') or '')]).lower().split()
            marked[el]=any(w in NONARTICLE or set(re.split(r'[-_]+',w))&NONARTICLE or 'author-bio' in w for w in words)
        if marked[el]:return True
    return False

def parse_publication(url,data,source):
    if data.startswith(b'%PDF-'):return pdf_reader.from_pdf(data,source,url)
    root=html.fromstring(data,parser=html.HTMLParser(encoding='utf-8',no_network=True))
    metadata=' '.join(root.xpath('//script[@type="application/ld+json"]/text()'))
    for x in root.xpath('//nav|//script|//style|//footer|//aside|//form'): x.drop_tree()
    title=root.xpath('string(//h1)') or root.xpath('string(//title)')
    date=day(root.xpath('string(//meta[@property="article:published_time"]/@content)') or
             root.xpath('string(//time/@datetime)') or root.xpath('string(//meta[@name="date"]/@content)'))
    if not date:
        m=re.search(r'"datePublished"\s*:\s*"(\d{4}-\d\d-\d\d)',metadata)
        if m: date=day(m.group(1))
    marked={}
    def body(blocks,strict=True):
        paras=[];sections=[];heading=''
        for x in blocks:
            if strict and outside(x,marked):continue
            t=clean(x.text_content(),1300)
            if len(t)>60 and sum(len(clean(a.text_content())) for a in x.iter('a'))>0.7*len(t):continue
            if x.tag in ('h2','h3','h4'):
                heading=t[:220]
                continue
            if len(t)<=40 or 'cookie' in t.lower():continue
            paras.append(t)
            sections.append(heading)
            if len(paras)>=300:break
        return paras,sections
    # Many sites mark only their related-post cards as <article>, or keep the text outside <main>.
    # Read each scope and keep the narrowest one that holds most of the page's paragraph text.
    def read(q):
        blocks=root.xpath(q)
        strict,loose=body(blocks),body(blocks,False)
        # Some themes name the whole article column "sidebar" or similar. If the marker test removes
        # most of the text it is wrong for this page, so ignore it. Link-heavy blocks are still skipped.
        return strict if sum(map(len,strict[0]))>=0.5*sum(map(len,loose[0])) else loose
    scopes=[read(q) for q in (
        '//article//p|//article//li[not(.//p)]|//article//h2|//article//h3|//article//h4',
        '//main//p|//main//li[not(.//p)]|//main//h2|//main//h3|//main//h4',
        '//p|//h2|//h3|//h4|//li[not(.//p)]')]
    size=[sum(map(len,x[0])) for x in scopes]
    paras,sections=next(x for x,n in zip(scopes,size) if n>=0.6*max(size))
    if not any(len(t)>60 for t in paras) and 'cert-in.org.in/' in url:
        paras=[clean(x.text_content(),1600) for x in root.xpath('//td[not(.//td)]')]
    paras=[t for t in paras if len(t)>40 and 'cookie' not in t.lower()]
    # A challenge or denial page may be readable from an archived copy. A page without article text is not.
    if title and CHALLENGE.search(title):raise Blocked()
    if not title or not paras or re.search('page not found',title,re.I):
        raise ValueError('No article text')
    if not date:
        found=re.search(r'/(20\d\d)/(\d\d)/(\d\d)/',url)
        if found: date=day('-'.join(found.groups()))
    rows=[]
    for table in root.xpath('//table'):
        heading=table.xpath('preceding::*[self::h2 or self::h3 or self::h4][1]')
        label=clean(heading[0].text_content() if heading else '')+' '+table.xpath('string(.//tr[1])')
        if not re.search(r'indicators? of compromise|\biocs?\b|hash|sha.?(256|1)|indicator|malicious (domains|ips)',label,re.I): continue
        headings=[clean(c.text_content()).lower() for c in table.xpath('(.//tr)[1]/*[self::td or self::th]')]
        values=[n for n,h in enumerate(headings) if re.fullmatch(r'indicator(?:s| value)?|value|ioc|hash|sha[- ]?(?:1|256)|md5|domain|ip(?: address)?|url',h)]
        for tr in table.xpath('.//tr[td]'):
            cells=[clean(c.text_content(),2100) for c in tr.xpath('./td')]
            if values and len(cells)==len(headings) and 'type' in headings:
                code=cells[headings.index('type')].lower()
                if re.search('registry|path|wallet|account|email',code): continue
            for j,cell in enumerate(cells):
                if values and j not in values: continue
                context=' · '.join(cells[:j]+cells[j+1:])
                for val in cell.split() if len(cell.split())<=4 else []:
                    item=indicator(val,context or label,date)
                    if item and item['kind']!='URL' and item['value'].lower().endswith(('.exe','.dll','.bat','.pdf','.docx','.vbs','.ps1','.zip','.rar','.png','.jpg')): continue
                    if item and not re.search(r'legitimate|benign|wallpaper|psexec|dual.use|victim|clean file|inactive|unrelated',context,re.I):
                        rows.append(item)
    lines=[]
    for x in root.xpath('//h2|//h3|//h4|//p[not(ancestor::table)]|//li[not(.//p)]|//pre'):
        lines.append(x.text_content()[:6000])
        if len(lines)>=850:break
    rows.extend(analysis21.text_iocs('\n'.join(lines),date))
    rows=list({r['value']:r for r in reversed(rows)}.values())
    refs=[]
    for href in (root.xpath('//article//a/@href|//main//a/@href') or root.xpath('//a/@href'))[:450]:
        try:ref=urljoin(url,href)
        except ValueError:continue
        if approved(ref) and canonical(ref)!=url:refs.append(canonical(ref))
    return document(source,title,url,' '.join(paras[:5]),date,sections=sections[:300],
                    iocs=rows,full=True,passages=paras[:300],references=list(dict.fromkeys(refs))[:60])

def pulses(q,names):
    headers={'X-OTX-API-KEY':key('OTX_API_KEY')}
    hits=fetch(OTX+'/search/pulses',headers=headers,params={'q':q,'limit':20,'sort':'modified'})['results']
    docs=[]
    for p in hits:
        if not match(' '.join([str(p.get(f) or '') for f in ['name','adversary','tags']]),names): continue
        pid=p.get('id','')
        if not re.fullmatch(r'[0-9a-fA-F]{24}',pid): continue
        refs=[x for x in (p.get('references') or []) if isinstance(x,str) and x.startswith('https://')]
        d=document('OTX',p['name'],'https://otx.alienvault.com/pulse/'+pid,p.get('description'),
                   day(p.get('modified') or p.get('created')),'Pulse',references=refs,
                   subject=q,iocs=[],tlp=p.get('tlp','unknown'))
        try:
            for page in (1,2,3):
                data=fetch(OTX+'/pulses/'+pid+'/indicators',headers=headers,params={'limit':100,'page':page,'include_inactive':0})
                for i in data['results']:
                    if i.get('is_active') in (False,0): continue
                    if i.get('type','').lower() not in ('ipv4','ipv6','domain','hostname','url','filehash-md5','filehash-sha1','filehash-sha256'): continue
                    v=indicator(i.get('indicator'),i.get('title') or 'OTX pulse association',day(i.get('created')))
                    if v: d['iocs'].append(v)
                if not data.get('next'): break
            else: d['partial']=True
        except (httpx.HTTPError,ValueError,KeyError,TypeError):
            d['partial']=True
        docs.append(d)
        if len(docs)==5: break
    return docs

def abuse(data):
    status=data.get('query_status')
    if status in ('no_result','no_results'): return []
    if status!='ok': raise ValueError('Feed rejected the query')
    return data

def fox(family=''):
    payload={'query':'malwareinfo','malware':family} if family else {'query':'get_iocs','days':1}
    data=abuse(fetch('https://threatfox-api.abuse.ch/api/v1/',headers={'Auth-Key':key('ABUSECH_AUTH_KEY')},json=payload,cap=30000000))
    docs=[]
    for r in data['data'] if data else []:
        label=clean(r.get('malware_printable') or r.get('malware'))
        date=day(r.get('last_seen') or r.get('first_seen'))
        v=indicator(r.get('ioc'),label+' · '+clean(r.get('threat_type_desc')),date)
        if v and str(r.get('id','')).isdigit():
            docs.append(document('ThreatFox',label,'https://threatfox.abuse.ch/ioc/'+str(r['id'])+'/',
                         v['context'],date,'Feed',subject=label,iocs=[v]))
    return docs

def urlhaus(tag):
    data=abuse(fetch('https://urlhaus-api.abuse.ch/v1/tag/',headers={'Auth-Key':key('ABUSECH_AUTH_KEY')},data={'tag':tag}))
    docs=[]
    for r in data['urls'] if data else []:
        date=day(r.get('date_added'))
        v=indicator(r.get('url'),'Distribution URL · '+clean(r.get('url_status')),date)
        if v and str(r.get('id','')).isdigit():
            docs.append(document('URLhaus',tag,'https://urlhaus.abuse.ch/url/'+str(r['id'])+'/',
                        v['context'],date,'Feed',subject=tag,iocs=[v]))
    return docs

def vt(v):
    i=indicator(v)
    if not i: raise ValueError('Invalid indicator')
    endpoint={'IPv4':'ip_addresses','IPv6':'ip_addresses','SHA-1':'files','SHA-256':'files','MD5':'files','Domain':'domains'}.get(i['kind'])
    if not endpoint: raise ValueError('Only hashes, IPs and domains are supported')
    r=fetch('https://www.virustotal.com/api/v3/'+endpoint+'/'+quote(i['value'],safe=''),
            headers={'x-apikey':key('VIRUSTOTAL_API_KEY')})['data']['attributes']
    return {k:r['last_analysis_stats'].get(k,0) for k in ('malicious','suspicious','harmless','undetected')}

def malpedia(q,family=False):
    """Public name lookup. A similar name is a lead, never a confirmed alias."""
    path='family' if family else 'actor'
    url='https://malpedia.caad.fkie.fraunhofer.de/api/find/'+path+'/'+quote(q,safe='')
    data=fetch(url)
    if not isinstance(data,(dict,list)): raise ValueError('Unexpected Malpedia schema')
    values=[]
    def unpack(obj):
        if isinstance(obj,dict):
            for k,v in obj.items():
                if isinstance(v,(list,dict)) and match(k,[q]): values.append(k)
                unpack(v)
        elif isinstance(obj,list):
            for v in obj: unpack(v)
        elif isinstance(obj,str) and 1<len(obj)<95 and not obj.startswith('http') and match(obj,[q]):
            values.append(obj)
    unpack(data)
    if not values: return []
    labels=list(dict.fromkeys(values))[:20]
    return [document('Malpedia','Name lookup · '+q,url,
             'Possible '+path+' matches in the catalog. Check scope before attribution. '+', '.join(labels),
             category='Directory',subject=q,relations=[['Name lead',s] for s in labels if normalized(s)!=normalized(q)])]

def brave_configured():
    return bool(os.getenv('BRAVE_SEARCH_API_KEY','').strip())

def web_search(q,names):
    from discovery import query_web
    return query_web(q,'cyber threat intelligence research',names)[0]

def saved_page(url,data):
    """A page the user saved from a browser. Parsed only: nothing in it is run or fetched, and no request is made to `url`."""
    url=str(url or '').strip()
    if not url.startswith('https://') or len(url)>2000:raise ValueError("Enter the page's public https address.")
    new=not approved(url)
    if new:
        import public_reader
        url=public_reader.candidate(url)
        host=urlsplit(url).hostname if url else ''
        # A recognized publisher's other paths stay unsupported, as in search results.
        if not url or host in PUBLISHERS or any(host.endswith('.'+v) for v in PUBLISHERS):
            raise ValueError('Unsupported page address. Enter the public https address of the article.')
        source=host.removeprefix('www.')
    else:
        url=canonical(url);source=PUBLISHERS[urlsplit(url).hostname]
    if data.startswith(b'%PDF-'):raise ValueError('Unsupported file. Use Import a local PDF for PDF files.')
    if not re.search(rb'<(?:!doctype\s+html|html|head|body|article|main|p|h1|title)[\s>]',data[:300000],re.I):
        raise ValueError('Unsupported file. Choose a saved .html or .htm page.')
    try:d=parse_publication(url,data,source)
    except Blocked:
        raise ValueError('The saved page is a challenge or access-denied page, not the article. Open the article in your browser, then save it again.') from None
    except ValueError as e:
        if str(e)=='No article text':raise ValueError('No article text found in the saved page.') from None
        raise
    if new:d.update(unreviewed=True,iocs=[],references=[],relations=[])
    d.update(url=url,imported=True)
    return d

PUBLIC_KINDS=('text/html','application/xhtml+xml','application/pdf')
def matched_article(row,budget=None):
    if not row.get('unreviewed'):return article(row['url'],budget)
    import public_reader
    try:
        data=public_reader.read(row['url'])
        d=parse_publication(row['url'],data,row['source'])
    except Exception as exc:
        # Same public-reader address rules for the archived copy. Only web.archive.org is contacted.
        url=public_reader.candidate(row['url'])
        if not url:raise
        d=from_archive(url,exc,budget,lambda data:parse_publication(row['url'],data,row['source']),12*1024**2,PUBLIC_KINDS)
        d['url']=row['url']
    # New domains are secondary leads. Do not accept their indicators, outbound links or alias assertions.
    d.update(unreviewed=True,iocs=[],references=[],relations=[])
    return d

def kev():
    for url in ('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
                'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'):
        try:
            rows=fetch(url)['vulnerabilities']
            by_id={r['cveID']:{k:clean(r.get(k),350) for k in ('vendorProject','product','vulnerabilityName','dateAdded','knownRansomwareCampaignUse','requiredAction')}
                   for r in rows if re.fullmatch(r'CVE-20\d\d-\d{4,8}',r.get('cveID',''))}
            if not by_id:raise ValueError('Invalid catalog')
            with archive.connect() as db:
                old=db.execute("SELECT v FROM state WHERE k='kev'").fetchone()
                previous=json.loads(old[0])['entries'] if old else {}
                db.execute("INSERT OR REPLACE INTO state VALUES ('kev',?)",(json.dumps(dict(entries=by_id,checked=archive.now(),url=url)),))
            return dict(catalog_count=len(by_id),added=len(by_id.keys()-previous.keys()))
        except Exception:
            if 'githubusercontent' in url:raise

def feodo():
    url='https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json'
    data=fetch(url)
    if not isinstance(data,list):raise ValueError('Unknown feed')
    docs=[]
    for item in data:
        label=clean(item.get('malware') or 'Feodo')
        when=day(item.get('last_online') or item.get('first_seen'))
        v=indicator(item.get('ip_address'),label+' · '+clean(item.get('status'))+' · check last observation',when)
        if v and v['kind'] in ('IPv4','IPv6'):
            docs.append(document('Feodo Tracker',label,url,v['context'],when,'Feed',
                                 subject=label,key=v['value']+'|'+label,iocs=[v]))
    return docs

def lookup(mode,value):
    it=indicator(value)
    if not it:raise ValueError('Unsupported indicator')
    if mode=='bazaar' and it['kind'] in ('SHA-256','SHA-1','MD5'):
        data=abuse(fetch('https://mb-api.abuse.ch/api/v1/',headers={'Auth-Key':key('ABUSECH_AUTH_KEY')},
                         data={'query':'get_info','hash':value}))
        if not data:return 'No matching metadata'
        row=data['data'][0]
        return ' · '.join(k+' '+clean(row.get(k) or 'unknown',80) for k in ('signature','first_seen','last_seen','file_type'))
    if mode=='noise' and it['kind']=='IPv4':
        row=fetch('https://api.greynoise.io/v3/community/'+value,headers={'key':key('GREYNOISE_API_KEY')})
        return ' · '.join(k+' '+clean(str(row.get(k,'unknown')),80) for k in ('noise','riot','classification','last_seen'))
    if mode=='urlscan' and it['kind']=='Domain':
        row=fetch('https://urlscan.io/api/v1/search/',params={'q':'domain:'+value,'size':5},
                  headers={'API-Key':key('URLSCAN_API_KEY')})
        return 'Existing scan results · '+str(int(row['total']))+' · no scan submitted'
    raise ValueError('Unsupported lookup')

def live_posts():
    if os.getenv('RANSOMWARE_LIVE_API_KEY'):
        result=fetch('https://api-pro.ransomware.live/victims/recent',headers={'X-API-KEY':key('RANSOMWARE_LIVE_API_KEY')})
        rows=result.get('victims',result.get('data')) if isinstance(result,dict) else result
        docs=parse_posts(rows)
    else:
        for url in ('https://api.ransomware.live/feed','https://ransomware.live/rss.xml','https://www.ransomware.live/rss.xml'):
            try:
                root=etree.fromstring(fetch(url,raw=True,cap=4000000),parser=etree.XMLParser(no_network=True,resolve_entities=False))
                rows=[]
                for item in root.xpath('//*[local-name()="item"]')[:150]:
                    title=clean(item.findtext('title'))
                    m=re.match(r'^[^\w]*(.+?) has (?:just )?published a new victim\s*:\s*(.+)$',title,re.I)
                    if m:group,victim=m.groups()
                    else:
                        m=re.fullmatch(r'(.{2,170}) by ([\w. -]{2,50})',title,re.I)
                        if not m:continue
                        victim,group=m.groups()
                    rows.append(dict(group=group,victim=victim,discovered=item.findtext('pubDate')))
                if not rows:raise ValueError('Unrecognized feed')
                docs=parse_posts(rows)
                break
            except Exception:
                if url.startswith('https://www.'):raise
    for d in docs:
        d.update(source='ransomware.live',url='https://www.ransomware.live/group/'+quote(d['subject'],safe=''))
    return docs

def discovery_candidates(docs,names=None,reread=()):
    """Prioritize exact titles, then summaries and references. Limit repeated results from one publisher."""
    known={d['url'] for d in docs if d.get('full') and d['url'] not in reread}
    candidates={}
    for d in sorted(docs,key=lambda d:d['date'],reverse=True):
        if d.get('local') or d['category'] in ('Claim','Feed','Directory'): continue
        if d['category']=='Pulse' and str(d.get('tlp')).lower() not in ('clear','white'):continue
        if names and not archive.relevant(d,names) and not (d['category']=='Headline' and match(urlsplit(d['url']).path,names)):continue
        if not names and d['category']!='Headline':continue
        for u in [d['url'],*d.get('references',[])]:
            if not approved(u):continue
            u=canonical(u)
            if u in known or u in candidates:continue
            score=0
            if names:
                if match(urlsplit(u).path,names):score+=3
                if u==d['url']:score+=4 if match(d['title'],names) else 2
                if u.lower().endswith('.pdf'):score+=2
            candidates[u]=score
    counts={}; order=[]
    for u in sorted(candidates,key=candidates.get,reverse=True):
        pub=PUBLISHERS[urlsplit(u).hostname]
        if counts.get(pub,0)>=3:continue
        counts[pub]=counts.get(pub,0)+1
        order.append(u)
    return order

def bibliography(names):
    """Cache only supported publication links and titles. No actor query sent to Malpedia."""
    with archive.connect() as db:
        prev=db.execute("SELECT v FROM state WHERE k='bibliography'").fetchone()
    snapshot=json.loads(prev[0]) if prev else {}
    if snapshot.get('day')!=archive.now()[:10]:
        raw=fetch('https://malpedia.caad.fkie.fraunhofer.de/api/get/bib',raw=True,cap=35000000)
        entries={}
        for entry in re.split(r'(?m)^\s*@\w+\s*[{(]',raw.decode('utf8','replace'))[1:]:
            fields=dict((k.lower(),clean(v.replace('{','').replace('}','').replace('\\_','_'),1700))
                        for k,v in re.findall(r'(?im)^\s*(title|url|howpublished|date)\s*=\s*["{](.*)[}"]\s*,?\s*$',entry[:9000]))
            title=fields.get('title','')
            url=fields.get('url',fields.get('howpublished','')).removeprefix('\\url')
            if title and approved(url):
                entries[canonical(url)]=[title,day(fields.get('date'))]
        if not entries:raise ValueError('Unexpected bibliography format')
        with archive.connect() as db:
            db.execute("INSERT OR REPLACE INTO state VALUES ('bibliography',?)",(json.dumps(dict(day=archive.now()[:10],entries=entries)),))
    else:entries=snapshot['entries']
    rows=[document(PUBLISHERS[urlsplit(u).hostname],title,u,'Reference indexed by Malpedia. Read the publication to evaluate its evidence.',when,'Headline')
          for u,(title,when) in entries.items() if match(title+' '+urlsplit(u).path,names)]
    return sorted(rows,key=lambda d:d['date'],reverse=True)[:35]
