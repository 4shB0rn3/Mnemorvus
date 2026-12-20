"""Bounded discovery of public threat reports for a single subject."""
import os
import re
import time
import json
import html
from collections import Counter
from concurrent.futures import ThreadPoolExecutor,as_completed
from urllib.parse import urlsplit
from datetime import datetime,timezone
import httpx
import archive as ar
import sources as src
import catalog
import evidence
import public_reader
import ranking
import extract

LIMITS={'quick':(3,8),'standard':(6,15),'deep':(12,24)}
EXTRACT={'quick':4,'standard':8,'deep':12}
QUESTIONS={
 'Identity':'threat actor also known as aliases',
 'Official advisories':'cybersecurity advisory FBI CISA filetype:pdf',
 'Public research':'threat actor campaign analysis',
 'Incident response':'incident response report technical analysis',
 'Dated activity':'campaign timeline first observed',
 'Indicators':'defender report indicators of compromise',
 'Source groups':'cybersecurity investigation news extortion',
 'Recent developments':'latest cyber threat report',
 'Independent research':'security research report filetype:pdf',
 'Vendor findings':'threat intelligence research blog',
 'Attribution':'cybersecurity attribution assessment',
 'Reported impact':'data extortion incident reporting',
}
def query_web(term,suffix,names):
    q=ar.clean(term.replace('"',' '),100)
    data=src.fetch('https://api.search.brave.com/res/v1/web/search',
        params={'q':f'"{q}" {suffix}'.strip(),'count':20,'spellcheck':'false','text_decorations':'false'},
        headers={'X-Subscription-Token':src.key('BRAVE_SEARCH_API_KEY').strip(),'Accept':'application/json'},cap=2500000)
    if not isinstance(data,dict) or data.get('error'):raise ValueError('Brave response unavailable')
    hits=(data.get('web') or {}).get('results',[])
    stats=Counter();found={}
    def clean(v):return ar.clean(html.unescape(re.sub('<[^>]*>',' ',str(v or ''))))
    for r in hits[:20]:
        stats['returned']+=1
        if not isinstance(r,dict):stats['blocked']+=1;continue
        u=r.get('url','')
        known=src.approved(u)
        title=clean(r.get('title'));desc=clean(r.get('description'))
        if not known:
            u=public_reader.candidate(u)
            if not u or not public_reader.SECURITY.search(title+' '+desc):
                stats['blocked']+=1;continue
            # Do not route around path restrictions on a known host.
            h=urlsplit(u).hostname
            if h in src.PUBLISHERS or any(h.endswith('.'+v) for v in src.PUBLISHERS):
                stats['blocked']+=1;continue
        if not ar.match(title+' '+desc+' '+urlsplit(u).path,names):
            stats['irrelevant']+=1;continue
        dest=src.canonical(u) if known else u
        if dest in found:stats['repeat']+=1;continue
        source=src.PUBLISHERS[urlsplit(u).hostname] if known else urlsplit(u).hostname.removeprefix('www.')
        found[dest]=ar.document(source,title or dest,dest,desc,category='Headline',via_brave=True,unreviewed=not known)
    return list(found.values()),stats

def why(e):
    if isinstance(e,src.NoArchive):return why(e.cause)+' · no archived copy'
    if isinstance(e,ValueError) and str(e) in ('Unsupported citation','Unsupported number','Unusable draft','Unexpected draft','Unexpected content','Unsupported research plan','Unexpected extraction'):
        return 'Model output failed validation'
    if isinstance(e,ValueError) and str(e) in ('Empty model reply','Model output limit reached'):return str(e)
    if isinstance(e,(KeyError,IndexError,TypeError)):return 'Unexpected model response'
    if isinstance(e,httpx.HTTPStatusError):
        n=e.response.status_code
        return {401:'Check API key',403:'Access denied',402:'Provider spending limit reached',429:'Rate limit or quota reached'}.get(n,'HTTP '+str(n))
    if isinstance(e,(TimeoutError,httpx.TimeoutException)):return 'Timeout'
    if isinstance(e,(OSError,httpx.RequestError)):return 'Connection or TLS failure'
    if isinstance(e,ValueError) and str(e) in ('No article text','Access denied','Unsupported document type','Non-public destination','Off-site redirect','Unsupported redirect','No public research','No readable text. Scanned documents require OCR before import.','Response exceeds size limit'):
        return str(e)
    if isinstance(e,ValueError) and re.fullmatch('Publisher HTTP [0-9]{3}',str(e)):return str(e)
    return 'Unexpected format or unavailable'

def save(docs):
    with ar.connect() as db:return ar.persist(db,docs)

def eligible(d,names):
    text=' '.join([d['title'],d['summary'],*d.get('passages',[])[:35]])
    if not ar.relevant(d,names):return False
    if not d.get('unreviewed'):return True
    if len(' '.join(d.get('passages',[])))<260 or not public_reader.SECURITY.search(text):return False
    return ar.match(d['title'],names) or sum(ar.match(t,names) for t in d.get('passages',[]))>=2

def state_key(q):return 'research23-'+ar.digest(ar.normalized(q))

def note_extraction(name,line):
    """A later extraction updates the saved trace so the Discovery tab does not show a stale line. Never creates one."""
    with ar.connect() as db:
        r=db.execute('SELECT v FROM state WHERE k=?',(state_key(name),)).fetchone()
        if not r:return
        data=json.loads(r[0])
        data['trace'].update(extraction=line,extracted=ar.now())
        db.execute('UPDATE state SET v=? WHERE k=?',(json.dumps(data),state_key(name)))

LATER=('extraction','extracted')
def same_run(a,b):
    # A later extraction job edits these two fields only. The trace still belongs to the same run.
    if not isinstance(a,dict) or not isinstance(b,dict):return a==b
    return {k:v for k,v in a.items() if k not in LATER}=={k:v for k,v in b.items() if k not in LATER}

def enrich_live(report):
    with ar.connect() as db:
        r=db.execute('SELECT v FROM state WHERE k=?',(state_key(report['name']),)).fetchone()
    if not r:return report
    data=json.loads(r[0])
    report['discovery']=data['trace']
    if data.get('draft'):
        held={d['id']:d for d in report['docs']}
        # Quotes may come from a stored passage as well as the summary.
        quotes=[(x,x['doc'] in held and ranking.supported_quote(held[x['doc']],x['quote'])) for f in data['draft'] for x in f['support']]
        if all(q for _,q in quotes):
            for x,q in quotes:x['quote']=q
            report['ai']=data['draft'];report['provider']='Kimi'
        else:report['warning']='Evidence changed. Request a new assessment for the current profile.'
    return report

THIN=600
def reread_key(url):return 'reread-'+ar.digest(url)

def thin(docs):
    """Stored research documents with almost no text, from an older reader fault. Not cached: read again,
    at most once a day per address. Local, imported, bundled and starter documents are kept as they are."""
    def old(when):
        try:return (datetime.now(timezone.utc)-datetime.fromisoformat(when)).total_seconds()>=86400
        except (TypeError,ValueError):return True
    # A read in the last day counts as the attempt: the stored text is what the page has now.
    urls=[d['url'] for d in docs if d.get('full') and d['category']=='Research' and d['url'].startswith('https://')
          and not any(d.get(k) for k in ('local','imported','bundled','starter'))
          and sum(map(len,d.get('passages') or []))<THIN and old(d.get('checked'))]
    if not urls:return set()
    with ar.connect() as db:
        tried={r[0]:r[1] for r in db.execute("SELECT k,v FROM state WHERE k LIKE 'reread-%'")}
    out=set()
    for u in urls:
        at=tried.get(reread_key(u))
        try:
            if at and (datetime.now(timezone.utc)-datetime.fromisoformat(json.loads(at)['at'])).total_seconds()<86400:continue
        except (ValueError,KeyError,TypeError):pass
        out.add(u)
    return out

def investigate(q,mode,use_ai,progress,recheck=None):
    """`recheck` (2.6 watchlist, None for every other caller) is a dict: in `brave` (bool), `reads`, `extract`;
    out `fresh` (reports read that were not stored before) and `kimi` (model requests made)."""
    limit,reads=LIMITS[mode]
    if recheck is not None:
        limit=min(limit,3);reads=min(reads,recheck.get('reads',reads));recheck.update(fresh=0,kimi=0)
    started=ar.now()
    trace=dict(mode=mode,started=started,budget=limit,read_limit=reads,queries=[],pages=[],providers=[],
               planning='Off',extraction='Off',assessment='Off',priorities=[],stats={},stage='Checking archive')
    stats=Counter(); pool={}; tried=set(); seen=set(); accepted=set()
    docs=ar.corpus()
    _,base=ar.resolve(q,docs)
    names,_=evidence.linked(base,docs)
    reread=thin(docs)
    known={d['url']:d for d in docs if d.get('full') and d['url'] not in reread}
    budget=src.ArchiveBudget()
    stats['archived']=0
    key_on=src.brave_configured() and (recheck is None or bool(recheck.get('brave')))
    held={d['url'] for d in docs if d.get('full')} if recheck is not None else set()
    ai=use_ai and os.getenv('AI_PROVIDER','').lower()=='kimi' and bool(os.getenv('KIMI_API_KEY'))
    rows=[]
    last_search=0.0
    def emit(stage):
        trace['stats']=dict(stats);trace['stage']=stage
        progress(json.loads(json.dumps(trace)),list(rows))
    def provider(name,status,count=0,added=0):
        r=dict(name=name,status=status,count=count,added=added)
        rows.append(r);trace['providers'].append(r)
    def push(d):
        u=d['url']
        if u in seen:
            stats['repeat']+=1
            if u in pool and d.get('via_brave'):pool[u]['via_brave']=True
            return
        seen.add(u)
        if u in known:
            old=known[u]
            if (datetime.now(timezone.utc)-datetime.fromisoformat(old['checked'])).total_seconds()<86400:
                stats['cached']+=1
                return
        pool[u]=d
    def link(u):
        if src.approved(u):
            push(ar.document(src.PUBLISHERS[urlsplit(u).hostname],u,src.canonical(u),'Reference',category='Headline'))
    def search(term,focus):
        nonlocal key_on,last_search
        suffix=QUESTIONS.get(focus,'cyber threat intelligence')
        if not key_on or len(trace['queries'])>=limit:return
        emit('Searching · '+focus)
        wait=1.1-(time.monotonic()-last_search)
        if wait>0:time.sleep(wait)
        last_search=time.monotonic()
        entry=dict(term=term,focus=focus,query='"'+term+'" '+suffix,kept=0,returned=0)
        trace['queries'].append(entry)
        try:
            hits,tally=query_web(term,suffix,names)
            stats.update(tally);entry.update(returned=tally['returned'],kept=len(hits),status='OK' if hits else 'No eligible matches')
            # Discovery snippets are leads. Never persist unknown publishers before evaluating the document.
            stats['added']+=save([d for d in hits if not d.get('unreviewed')])
            for d in hits:push(d)
        except Exception as exc:
            entry['status']=why(exc)
            key_on=False
    def read(row):
        d=src.matched_article(row,budget)
        if not eligible(d,names):return None
        if row.get('via_brave'):d['via_brave']=True
        return d
    def fetch_best(n):
        if n<1:return
        batch=[];counts=Counter()
        def score(d):
            points=5*ar.match(d['title'],names)+3*ar.match(urlsplit(d['url']).path,names)
            points+=6*(d['source'] in catalog.GOV)+int(d['source'] not in catalog.NEWS and not d.get('unreviewed'))+int(d['url'].lower().endswith('.pdf'))
            points+=int(d.get('via_brave',False))-int(d.get('unreviewed',False))
            return points
        ranked=sorted(pool.values(),key=score,reverse=True)
        for cap in (1,2,5):
            for d in ranked:
                u=d['url']
                if len(batch)>=n or len(tried)>=reads:break
                if u in tried or counts[d['source']]>=cap:continue
                counts[d['source']]+=1;batch.append(d);tried.add(u);pool.pop(u,None)
        if not batch:return
        again=[d['url'] for d in batch if d['url'] in reread]
        if again:
            with ar.connect() as db:
                for u in again:db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',(reread_key(u),json.dumps(dict(url=u,at=ar.now()))))
        emit('Reading '+str(len(batch))+' candidate reports')
        with ThreadPoolExecutor(max_workers=4) as workers:
            jobs={workers.submit(read,d):d for d in batch}
            for job in as_completed(jobs):
                row=jobs[job];p=dict(url=row['url'],source=row['source'])
                try:
                    doc=job.result()
                    if doc is None:
                        stats['rejected']+=1;p['status']='Insufficient actor evidence'
                    else:
                        stats['added']+=save([doc]);stats['read']+=1
                        if recheck is not None and doc['url'] not in held:recheck['fresh']+=1
                        p.update(title=doc['title'],status='Partial' if doc.get('partial') else 'Read',tier=evidence.tier(doc))
                        if doc.get('archived'):
                            p['archived']=doc['archived'];stats['archived']+=1
                        accepted.add(doc['source'])
                        for u in doc.get('references',[]):
                            if u.lower().endswith('.pdf') or ar.match(urlsplit(u).path,names):link(u)
                except Exception as exc:
                    p['status']=why(exc);stats['failed']+=1
                trace['pages'].append(p)
                emit('Reading reports · '+str(len(trace['pages']))+' checked')
    # Archive references, including relevant public ATT&CK and TLP clear references.
    for u in src.discovery_candidates(docs,names,reread)[:30]:link(u)
    if key_on:search(base[0],'Public research')
    else:provider('Brave Search','Off' if recheck is not None and src.brave_configured() else 'Key missing')
    tasks={'Malpedia bibliography':lambda:src.bibliography(names)}
    if os.getenv('OTX_API_KEY'):tasks['OTX']=lambda:src.pulses(base[0],names)
    if mode!='quick' or not key_on:
        tasks.update({'Malpedia':lambda:src.malpedia(base[0]),'RansomLook':src.posts,'ransomware.live':src.live_posts})
    def feed_matches(site):
        found=src.feed(site,budget)
        kept=src.Entries(d for d in found if ar.relevant(d,names))
        kept.archived=getattr(found,'archived','')
        return kept
    if not key_on or (not pool and not stats['cached']):
        for site in src.FEEDS:
            tasks[site]=lambda site=site:feed_matches(site)
        for site in src.SEARCH_SITES:
            tasks[site]=lambda site=site:[ar.document(src.PUBLISHERS[urlsplit(u).hostname],u,u,'Publisher result',category='Headline') for u in src.discover(site,base[0])]
    emit('Checking publication indexes')
    with ThreadPoolExecutor(max_workers=5) as workers:
        jobs={workers.submit(fn):label for label,fn in tasks.items()}
        for job in as_completed(jobs):
            label=jobs[job]
            try:
                entries=job.result()
                if label in ('RansomLook','ransomware.live'):
                    entries=[d for d in entries if ar.relevant(d,names)]
                added=save(entries)
                provider(label,'Archived copy' if getattr(entries,'archived','') else 'OK' if entries else 'No match',len(entries),added)
                for d in entries:
                    if d['category']=='Headline' and src.approved(d['url']):push(d)
                    if d['category']=='Pulse' and str(d.get('tlp')).lower() in ('clear','white'):
                        for u in d.get('references',[]):link(u)
            except Exception as exc:provider(label,why(exc))
            emit('Checking publication indexes')
    fetch_best(max(3,reads//3))
    initial=ar.profile(q)
    priority=[]
    if ai and key_on and mode!='quick':
        emit('Kimi · prioritizing evidence gaps')
        try:
            if recheck is not None:recheck['kimi']+=1
            priority=ranking.plan(initial,list(QUESTIONS))
            trace.update(priorities=priority,planning='Validated')
        except Exception as exc:trace['planning']='Fallback · '+why(exc)
    elif use_ai:trace['planning']='Local prioritization'
    used={'Public research'}
    searched={ar.normalized(base[0])}
    while key_on and len(trace['queries'])<limit:
        docs=ar.corpus()
        _,base=ar.resolve(q,docs)
        names,leads=evidence.linked(base,docs)
        current=ar.profile(q)
        gaps=current['gaps']
        aliases=[n for n in names if ar.normalized(n) not in searched and 4<=len(n)<=60]
        actual=[n for n in aliases if ar.normalized(n.replace(' ',''))!=ar.normalized(q.replace(' ',''))]
        order=['Official advisories' if 'Official advisories' in gaps else 'Identity',*priority,*gaps,'Identity','Incident response',*QUESTIONS]
        focus=next((f for f in order if f in QUESTIONS and f not in used),None)
        if actual and (len(searched)==1 or len(trace['queries'])%3==0):
            term=actual[0];focus='Related name';searched.add(ar.normalized(term))
        elif focus:
            term=base[0];used.add(focus)
        else:break
        if len(trace['queries'])>=3 and not gaps and current['coverage']['Source groups']>=3:break
        search(term,focus)
        if len(trace['queries'])<limit:
            fetch_best(max(1,(reads-len(tried))//max(1,limit-len(trace['queries'])+1)))
    fetch_best(reads-len(tried))
    if pool and len(tried)<reads:fetch_best(reads-len(tried))
    stats.update(publishers=len(accepted),pending=len(pool),eligible=len(seen))
    if trace['queries']:
        error=next((it['status'] for it in trace['queries'] if it['status'] not in ('OK','No eligible matches')),None)
        provider('Brave Search',error or ('OK' if any(t['kept'] for t in trace['queries']) else 'No eligible matches'),
                 sum(t['kept'] for t in trace['queries']))
    provider('Research reader','Partial' if stats['failed'] else 'OK' if stats['read'] else 'No match',stats['read'],stats['added'])
    p=ar.profile(q)
    if recheck is not None and ai and not recheck['fresh']:
        # A watchlist re-check spends nothing on the model unless it read a new report.
        ai=use_ai=False;trace.update(extraction='Skipped · no new reports',assessment='Skipped · no new reports')
    if ai:
        emit('Kimi · extracting tradecraft')
        try:
            r=extract.run(p,EXTRACT[mode] if recheck is None else recheck.get('extract',EXTRACT[mode]),emit)
            if recheck is not None:recheck['kimi']+=r['requested']
            trace['extraction']=extract.summary(r)
            status='Up to date' if not r['requested'] else ('Partial' if r['failed'] else 'OK') if r['stored'] else r['error']
            p=ar.profile(q)
            provider('Kimi extraction',status,r['items'],r['stored'])
        except Exception as exc:
            trace['extraction']='No result · '+why(exc);provider('Kimi extraction',why(exc))
    elif use_ai:trace['extraction']='Check Kimi settings'
    trace['gaps']=p['gaps'];draft=[]
    if ai:
        emit('Kimi · checking cited assessment')
        try:
            if recheck is not None:recheck['kimi']+=1
            tally={};draft=ranking.assess(p,tally)
            trace['assessment']=ranking.note(tally)
        except Exception as exc:trace['assessment']='No draft · '+why(exc)
    elif use_ai:trace['assessment']='Check Kimi settings'
    trace['finished']=ar.now()
    emit('Complete')
    if recheck is not None and not draft:
        # A re-check without a new assessment keeps the earlier one; enrich_live still checks its quotes.
        with ar.connect() as db:
            old=db.execute('SELECT v FROM state WHERE k=?',(state_key(p['name']),)).fetchone()
        if old:draft=json.loads(old[0]).get('draft') or []
    with ar.connect() as db:
        db.execute('INSERT OR REPLACE INTO state VALUES (?,?)',(state_key(p['name']),json.dumps(dict(trace=trace,draft=draft))))
    return rows
