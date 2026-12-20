"""Evidence and indicator storage, shared between the dashboard and report renderer."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
from functools import lru_cache
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit
import config

def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

@contextmanager
def connect():
    db = sqlite3.connect(config.DB, timeout=15)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()

def setup():
    with connect() as db:
        db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY, payload TEXT, first TEXT, checked TEXT);
        CREATE TABLE IF NOT EXISTS decisions(value TEXT PRIMARY KEY, verdict TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, started TEXT, topic TEXT, results TEXT);
        CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, created TEXT, name TEXT, payload TEXT);
        CREATE TABLE IF NOT EXISTS investigations(
            id INTEGER PRIMARY KEY, query TEXT NOT NULL, name TEXT NOT NULL, mode TEXT NOT NULL,
            started TEXT NOT NULL, finished TEXT, status TEXT NOT NULL,
            documents INTEGER DEFAULT 0, indicators INTEGER DEFAULT 0, has_ai INTEGER DEFAULT 0,
            queries INTEGER DEFAULT 0, payload BLOB, checkpoint BLOB, legacy TEXT UNIQUE);
        CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS facts(doc TEXT NOT NULL, subject TEXT NOT NULL, payload TEXT NOT NULL,
                                         created TEXT NOT NULL, PRIMARY KEY(doc,subject));
        """)
        # 2.6 C1/C2: VirusTotal triage results and drafted behaviour hunts.
        db.execute('CREATE TABLE IF NOT EXISTS triage(value TEXT PRIMARY KEY, stats TEXT, checked TEXT, auto INTEGER DEFAULT 0)')
        db.execute('CREATE TABLE IF NOT EXISTS hunts(subject TEXT PRIMARY KEY, payload TEXT, created TEXT)')
        if not db.execute("SELECT 1 FROM state WHERE k='initial'").fetchone():
            persist(db, json.loads((config.ROOT/'starter.json').read_text(encoding='utf8')))
            db.execute("INSERT INTO state VALUES ('initial','yes')")

        # Runs once for existing v2 archives as well as fresh ones. Keep users' evidence intact.
        if not db.execute("SELECT 1 FROM state WHERE k='research-20261213'").fetchone():
            notes=json.loads((config.ROOT/'research.json').read_text(encoding='utf8'))
            for d in notes:
                for item in d['iocs']:
                    if not indicator(item['value']): raise ValueError('Bad reference indicator')
                uid=digest(d['source']+'|'+d['url']+'|')
                if not db.execute('SELECT 1 FROM docs WHERE id=?',(uid,)).fetchone():
                    persist(db,[d])
            db.execute("INSERT INTO state VALUES ('research-20261213','yes')")

        # Existing archives retain IDs and timestamps. Re-index older public articles only once.
        if not db.execute("SELECT 1 FROM state WHERE k='names-v23'").fetchone():
            import evidence
            for uid,raw in db.execute("SELECT id,payload FROM docs WHERE payload LIKE '%full%'").fetchall():
                doc=json.loads(raw)
                if doc.get('full') and doc['category']=='Research' and 'name_links' not in doc:
                    doc['name_links']=evidence.naming(doc)
                    db.execute('UPDATE docs SET payload=? WHERE id=?',(json.dumps(doc,ensure_ascii=False),uid))
            db.execute("INSERT INTO state VALUES ('names-v23','yes')")

        # 2.6 B1/B2: what changed since the previous record (History list note) and the watchlist.
        if 'note' not in {r[1] for r in db.execute('PRAGMA table_info(investigations)')}:
            db.execute('ALTER TABLE investigations ADD COLUMN note TEXT')
        db.execute('''CREATE TABLE IF NOT EXISTS watch(name TEXT PRIMARY KEY, label TEXT, added TEXT, kimi INTEGER,
                      brave INTEGER, checked TEXT, result TEXT)''')

def clean(s, n=1000):
    return ' '.join(str(s or '').split())[:n]

def normalized(s):
    words=re.sub(r'[\W_]+',' ',str(s).casefold()).strip()
    return re.sub(r'\b(apt|unc|fin) (\d+)\b',r'\1\2',words)

@lru_cache(maxsize=4096)
def _name_key(name):
    """Normalized name plus the letter and digit runs that must all occur in any matching text."""
    n=normalized(name)
    return n,tuple(re.findall(r'[^\W\d_]+|\d+',n))

def match(s, names):
    # Cheap screen first. Normalizing every passage of every document dominated profile time on large archives.
    low=str(s).casefold()
    live=[k for k,parts in map(_name_key,names) if k and all(p in low for p in parts)]
    if not live: return False
    s=' '+normalized(s)+' '
    return any(' '+k+' ' in s for k in live)

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()[:24]

def indicator(s, context='', date=''):
    """Parse a typed feed field or IOC table cell. Never scan an entire page for IPs."""
    v=clean(s,10000).replace('[.]','.').replace('[:] ',':').replace('[:]',':')
    v=re.sub('^hxxp','http',v,flags=re.I)
    if not v or len(v)>2048 or any(c.isspace() for c in v):
        return
    if len(v) in (32,40,64) and re.fullmatch('[A-Fa-f0-9]+',v):
        typ={32:'MD5',40:'SHA-1',64:'SHA-256'}[len(v)]
        v=v.lower()
    else:
        try:
            if '%' in v: raise ValueError()
            a=ipaddress.ip_address(v)
            if not a.is_global or a.is_multicast: return
            v,typ=str(a),'IPv'+str(a.version)
        except ValueError:
            try:
                is_url=v.lower().startswith(('http://','https://'))
                u=urlsplit(v if is_url else '//'+v)
                if u.username is not None or u.password is not None or '\\' in v: return
                host=(u.hostname or '').rstrip('.')
                port=u.port
                if not is_url and (u.path or u.query or u.fragment): return
                try:
                    a=ipaddress.ip_address(host)
                    if not a.is_global or a.is_multicast: return
                except ValueError:
                    if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',host): return
                    if host.endswith(('.onion','.local','.internal','.invalid','.test','.example')): return
                if is_url: typ='URL'
                elif port:
                    typ='Endpoint'
                    v=(f'[{host}]' if ':' in host else host)+':'+str(port)
                else: typ,v='Domain',host
            except ValueError: return
    return dict(value=v,kind=typ,context=clean(context,350),date=clean(date,10))

def document(source, title, url, summary, date='', category='Research', **extra):
    return dict(source=source,title=clean(title,280),url=url,summary=clean(summary,2000),
                date=clean(date,10),category=category,**extra)

def persist(db, entries):
    count=0
    for d in entries:
        d['iocs']=[i for i in d.get('iocs',[]) if i]
        uid=d.get('id') or digest(d['source']+'|'+d['url']+'|'+d.get('key',''))
        old=db.execute('SELECT payload FROM docs WHERE id=?',(uid,)).fetchone()
        if old:
            prev=json.loads(old[0])
            if d.get('via_brave') and not prev.get('via_brave'):
                prev['via_brave']=True
                db.execute("UPDATE docs SET payload=? WHERE id=?",(json.dumps(prev,ensure_ascii=False),uid))
            if prev.get('via_brave'):d['via_brave']=True
            # A later RSS headline must not overwrite an article with richer evidence.
            if prev.get('bundled'):
                if not d.get('full'): continue
                # Retain the dated assessment and append only reviewed page structure.
                if not match(d['title']+' '+' '.join(d.get('passages',[])),[prev['subject']]):
                    raise ValueError('Publisher returned a page without the subject')
                prior={x['value']:x for x in prev['iocs']}
                if match(d['title'],[prev['subject']]):
                    for item in d['iocs']: prior.setdefault(item['value'],item)
                d=dict(prev,full=True,references=d.get('references',[]),passages=d.get('passages',[]),iocs=list(prior.values()))
            if prev.get('full') and not d.get('full'): continue
            if d.get('full') and not d.get('date'): d['date']=prev['date']
            if prev.get('starter') and d.get('full') and not d.get('relations'):
                d['relations']=prev.get('relations',[])
                if not d.get('iocs') and prev.get('iocs'):
                    d['iocs']=prev['iocs']
                    d['starter']=True
            if prev.get('starter') and d['category']=='Research' and not d.get('full'): continue
            if prev.get('iocs') and not d['iocs'] and d.get('partial'): continue
        if d['category']=='Research' and d.get('full'):
            import evidence
            d['name_links']=evidence.naming(d)
        d['id']=uid
        t=now()
        db.execute("""INSERT INTO docs VALUES(?,?,?,?) ON CONFLICT(id)
                   DO UPDATE SET payload=excluded.payload, checked=excluded.checked""",
                   (uid,json.dumps(d,ensure_ascii=False),t,t))
        count+=not old
    return count

def corpus():
    with connect() as db:
        return [dict(json.loads(r[0]),first=r[1],checked=r[2]) for r in db.execute(
            "SELECT payload,first,checked FROM docs ORDER BY checked DESC")]

def catalog(docs):
    return [d for d in docs if d['category']=='Profile']

def resolve(q,docs):
    profiles=catalog(docs)
    for d in docs:
        if d.get('bundled') and normalized(q) in [normalized(d['subject'])+s for s in ('',' ransomware',' extortion group')]:
            q=d['subject']
            break
    exact=[d for d in profiles if normalized(q) in (normalized(d['title']),normalized(d.get('external','')))]
    possible=exact or [d for d in profiles if normalized(q) in map(normalized,d.get('aliases',[]))]
    if len(possible)>1:
        raise ValueError('Ambiguous associated name. Choose '+', '.join(d['title'] for d in possible))
    p=possible[0] if possible else {}
    names=list(dict.fromkeys([p.get('title',q),q,*p.get('aliases',[])]))
    return p,names

def relevant(d,names):
    if d['category']=='Profile': return normalized(d['title'])==normalized(names[0])
    if d.get('subject'): return match(d['subject'],names) and normalized(d['subject']) in map(normalized,names)
    return (match(d['title']+' '+d['summary'],names) or any(match(s,names) for s in d.get('passages',[]))
            or any(match(s,names) for s in d.get('sections',[])))

def inventory(docs):
    import analysis21
    analysis21.origins(docs)
    with connect() as db:
        states={r[0]:r[1] for r in db.execute('SELECT value,verdict FROM decisions')}
    rows={}
    for d in docs:
        for i in d['iocs']:
            v=i['value']
            row=rows.setdefault(v,dict(kind=i['kind'],value=v,status=states.get(v,'Pending'),
                                     date='',first=d['first'],sources=[],evidence=[]))
            row['first']=min(row['first'],d['first'])
            row['date']=max(row['date'],i.get('date') or d['date'])
            if d['id'] in row['sources']: continue
            row['sources'].append(d['id'])
            row['evidence'].append(dict(id=d['id'],source=d['source'],title=d['title'],url=d['url'],
                                        context=i['context'],page=i.get('page'),cluster=d['cluster'],public=d['category']=='Research' and not d.get('local'),date=i.get('date') or d['date']))
    for r in rows.values():
        pubs=[e for e in r['evidence'] if e['public']]
        r['publishers']=len({e['source'] for e in pubs})
        r['groups']=len({e['cluster'] for e in pubs})
    # 2.6 C1: VirusTotal counts and automatic approval. A manual decision always wins.
    import triage
    triage.annotate(rows.values(),states)
    return sorted(rows.values(),key=lambda r:(r['publishers']>1,r['date']),reverse=True)

def export_csv(rows):
    out=io.StringIO()
    w=csv.writer(out)
    w.writerow(['type','indicator','latest_source_date','first_import_utc','references','role'])
    for r in rows:
        if r['status']=='Approved' and r['evidence']:
            cells=[r['kind'],r['value'],r['date'],r['first'],' | '.join(e['url'] for e in r['evidence']),
                   ' | '.join(e['context'] for e in r['evidence'])]
            w.writerow(["'"+s if s.startswith(('=','+','-','@')) else s for s in cells])
    return out.getvalue()

def collapse(hits,subject):
    """One research article stored under two addresses is shown once. The other addresses go to 'also'."""
    groups={}
    for d in hits:
        if d['category']=='Research':groups.setdefault((d['source'],' '.join(d.get('passages') or [d['summary']])),[]).append(d)
    copies=[g for g in groups.values() if len(g)>1]
    if not copies:return hits
    import extract
    # Keep the copy extraction already used, so stored facts stay attached to a shown document.
    have=extract.stored([d['id'] for g in copies for d in g],subject)
    gone=set()
    for g in copies:
        g.sort(key=lambda d:(extract.ok(d),d.get('date') or '',d['id']),reverse=True)
        keep=g[0] if g[0]['id'] in have else next((d for d in g if d['id'] in have),g[0])
        values={i['value'] for i in keep.get('iocs',[])}
        for d in g:
            if d is keep:continue
            gone.add(id(d))
            if d['url']!=keep['url'] and d['url'] not in keep.setdefault('also',[]):keep['also'].append(d['url'])
            keep['iocs']=keep.get('iocs',[])+[i for i in d.get('iocs',[]) if i['value'] not in values]
            values|={i['value'] for i in d.get('iocs',[])}
    return [d for d in hits if id(d) not in gone]

def profile(q):
    docs=corpus()
    p,names=resolve(q,docs)
    import evidence
    names,leads=evidence.linked(names,docs)
    hits=collapse(evidence.boilerplate(evidence.furniture([d for d in docs if relevant(d,names)]),names),names[0])
    for d in hits:evidence.scope(d,names)
    from catalog import GOV
    hits.sort(key=lambda d:(d['category']=='Profile',d['category']=='Research',not d.get('mention_only'),not d.get('unreviewed'),
                            d['category']!='Claim',-d.get('priority',10),d['source'] in GOV,d['date']),reverse=True)
    for d in hits:
        if d.get('passages') and not match(d['summary'],names):
            chosen=next((s for s in d['passages'] if match(s,names)),None)
            if chosen: d['summary']=chosen
    relationships=[]
    for d in hits:
        for k,v in d.get('relations',[])+[['Associated name',s] for s in d.get('aliases',[])]:
            relationships.append(dict(kind=k,label=v,doc=d['id']))
    relationships=list({(r['kind'],r['label']):r for r in reversed(relationships)}.values())[::-1]
    if not relationships:
        seen=set()
        for d in hits:
            if d['category']=='Claim' or d['source'] in seen: continue
            seen.add(d['source'])
            relationships.append(dict(kind=d['category'],label=d['source'],doc=d['id']))
    with connect() as db:
        history=[dict(r) for r in db.execute('SELECT * FROM runs ORDER BY id DESC')
                 if normalized(r['topic']) in map(normalized,names) or r['topic']=='Daily']
    for r in history[:2]: r['results']=json.loads(r['results'])
    from analysis21 import checks
    import extract
    report=extract.aggregate(evidence.enrich(checks(dict(name=names[0],query=q,created=now(),aliases=p.get('aliases',[]),
                external=p.get('external',''),docs=hits,edges=relationships,iocs=inventory(hits),
                history=history[:2],official=bool(p),ai=[])),leads))
    # 2.6 C2: hunt pack counts only. The full pack is built by GET /api/hunt and frozen into snapshots.
    import hunt
    report['hunt']=hunt.counts(report)
    return report
