import asyncio
import json
import os
import re
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit
import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import archive as ar
import config
import ranking
import reader
import sources as src
import pdf_reader
import discovery
import logbook
import extract
from datetime import date
import changes
import watch

ar.setup()
logbook.recover()
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
app.mount('/static',StaticFiles(directory=config.ROOT/'static'),name='static')
token=secrets.token_hex(24)
lock=threading.Lock()
progress={'running':False,'results':[]}

@app.middleware('http')
async def local(request:Request,call_next):
    host=request.headers.get('host','')
    if host.split(':')[0] not in ('127.0.0.1','localhost','testserver'):
        return Response('Open via localhost',status_code=403)
    if request.method!='GET' and (request.headers.get('x-local-token')!=token or
             request.headers.get('origin','http://'+host)!='http://'+host):
        return Response('Reload the local app',status_code=403)
    r=await call_next(request)
    r.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
        'Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'; object-src 'none'; style-src 'self' 'unsafe-inline'; base-uri 'none'"})
    return r

@app.get('/')
def home():
    return FileResponse(config.ROOT/'static/index.html')

class Action(BaseModel):
    q:str=Field(default='',max_length=2048)
    value:str=Field(default='',max_length=2048)
    mode:str=Field(default='',max_length=40)
    urls:list[str]=Field(default_factory=list,max_length=12)

def reason(e):
    if isinstance(e,src.NoArchive): return reason(e.cause)+' · no archived copy'
    if isinstance(e,src.NoKey): return 'Key missing'
    if isinstance(e,httpx.HTTPStatusError): return f'HTTP {e.response.status_code}'
    if isinstance(e,httpx.TimeoutException): return 'Timeout'
    if isinstance(e,httpx.RequestError): return 'Network error'
    if isinstance(e,ValueError) and str(e) in ('No article text','Unexpected XML','No supported index entries','No supported feed entries','Unexpected bibliography format','Unrecognized feed','Response exceeds size limit','No readable text. Scanned documents require OCR before import.','PDF parsing failed. Check the dependency, file integrity, password and size.','Publisher not allowed','Too many redirects','Publisher returned a page without the subject'):
        return str(e)
    return discovery.why(e)

def task(name,func):
    try:
        docs=func()
        if isinstance(docs,dict) and 'catalog_count' in docs:
            return dict(name=name,status='OK',count=docs['catalog_count'],added=docs['added'])
        if isinstance(docs,dict) and 'source' in docs:
            docs=[docs]
        if not isinstance(docs,list):
            raise ValueError('Invalid source records')
        with ar.connect() as db: n=ar.persist(db,docs)
        partial=any(d.get('partial') for d in docs)
        if getattr(docs,'archived',''):return dict(name=name,status='Archived copy',count=len(docs),added=n)
        return dict(name=name,status='Partial' if partial else ('OK' if docs else 'No match'),count=len(docs),added=n)
    except Exception as e:
        return dict(name=name,status=reason(e),count=0,added=0)

def work(q,mode,urls_in=(),use_ai=False,history_id=None):
    global progress
    started=ar.now()
    results=[]
    watched=[]      # 2.6 B2: watchlist re-checks of this collection
    try:
        if mode in discovery.LIMITS:
            history_id=history_id or logbook.start(q,mode)
            def publish(trace,rows):
                logbook.checkpoint(history_id,trace)
                progress.update(results=rows,trace=trace)
            results=discovery.investigate(q,mode,use_ai,publish)
            with ar.connect() as db:
                db.execute('INSERT INTO runs(started,topic,results) VALUES (?,?,?)',(started,q,json.dumps(results)))
            if not logbook.finish(history_id,profile(q)):
                raise ValueError('Could not save investigation')
            return
        docs=ar.corpus()
        budget=src.ArchiveBudget()
        brave_hits=[]
        if mode in ('discover','brave') and src.brave_configured():
            _,search_names=ar.resolve(q,docs)
            search_names,_=discovery.evidence.linked(search_names,docs)
            def search_brave():
                found=src.web_search(q,search_names)
                brave_hits.extend(found)
                return [d for d in found if not d.get('unreviewed')]
            outcome=task('Brave Search',search_brave)
            if brave_hits:outcome.update(status='OK',count=len(brave_hits))
            outcome['matches']=[dict(title=d['title'],source=d['source'],url=d['url']) for d in brave_hits]
            outcome['status']={'HTTP 401':'Check API key','HTTP 403':'Access denied','HTTP 422':'Check key or query',
                               'HTTP 429':'Rate limit or quota reached','No match':'No eligible matches'}.get(outcome['status'],outcome['status'])
            results.append(outcome)
            progress.update(results=list(results))
        if mode=='brave':
            known={d['url'] for d in docs if d.get('full')}
            def get_match(url):
                row=next(r for r in brave_hits if r['url']==url)
                doc=src.matched_article(row,budget)
                if not discovery.eligible(doc,search_names):return []
                doc['via_brave']=True
                return doc
            urls=[d['url'] for d in brave_hits if d['url'] not in known]
            tasks={f"{i+1} · {urlsplit(u).hostname}":(lambda u=u:get_match(u)) for i,u in enumerate(urls[:10])}
        elif mode=='daily':
            tasks={label:(lambda l=label:src.feed(l,budget)) for label in src.FEEDS}
            tasks.update({'RansomLook':src.posts,'ThreatFox':src.fox,'CISA KEV':src.kev,'Feodo Tracker':src.feodo,'ransomware.live':src.live_posts})
            last=max((d['checked'] for d in docs if d['category']=='Profile' and not d.get('starter')),default='')
            with ar.connect() as db:
                listed=db.execute("SELECT 1 FROM state WHERE k='attack-techniques'").fetchone()
            if not last or not listed or datetime.fromisoformat(last)<datetime.now(timezone.utc)-timedelta(days=7):
                tasks['MITRE ATT&CK']=src.attack
            else: results.append(dict(name='MITRE ATT&CK',status='Cached',count=0,added=0))
        elif mode=='batch':
            tasks={f'Article {i+1} · {urlsplit(u).hostname}':(lambda url=u:src.article(url,budget))
                   for i,u in enumerate(urls_in) if src.approved(u)}
            for u in urls_in:
                if u.startswith('rejected-'):results.append(dict(name='Link '+str(int(u.split('-')[1])+1),status='Unsupported direct link',count=0,added=0))
        elif mode=='discover':
            def get_articles(host):
                try:
                    return src.discover(host,q),None
                except Exception as e:
                    return [],reason(e)
            _,names=ar.resolve(q,docs)
            def matched_feed(label):
                found=src.feed(label,budget)
                kept=src.Entries(d for d in found if ar.relevant(d,names) or ar.match(urlsplit(d['url']).path,names))
                kept.archived=getattr(found,'archived','')
                return kept
            tasks={label:(lambda l=label:matched_feed(l)) for label in src.FEEDS}
            tasks['Malpedia bibliography']=lambda:src.bibliography(names)
            def provisional(d):
                doc=src.matched_article(d,budget)
                if not discovery.eligible(doc,names):return []
                doc['via_brave']=True
                return doc
            for i,d in enumerate([r for r in brave_hits if r.get('unreviewed')][:4]):
                tasks[f"New publisher {i+1} · {d['source']}"]=lambda d=d:provisional(d)
            with ThreadPoolExecutor(max_workers=4) as pool:
                for host,(urls,err) in zip(src.SEARCH_SITES,pool.map(get_articles,src.SEARCH_SITES)):
                    results.append(dict(name=host+' search',status=err or ('OK' if urls else 'No match'),
                                        count=len(urls),added=0))
                    def read_result(url):
                        d=src.article(url,budget)
                        return d if ar.relevant(d,names) else []
                    for i,u in enumerate(urls):
                        tasks[f'{host} · {i+1}']=lambda url=u:read_result(url)
            progress.update(results=list(results))
        elif mode=='article':
            tasks={'Publication':lambda:src.article(q,budget)}
        elif mode=='telegram':
            def sync():
                result=asyncio.run(reader.index_channels())
                if not result.get('success'): raise ValueError()
                return result
            try:
                out=sync()
                results.append(dict(name='Local reader',status='Partial' if out['errors'] else 'OK',count=out['messages_indexed'],added=out['messages_indexed']))
            except Exception:
                results.append(dict(name='Local reader',status='Check login or permissions',count=0,added=0))
            tasks={}
        elif mode=='family':
            tasks={'Malpedia':lambda:src.malpedia(q,True),'ThreatFox':lambda:src.fox(q),'URLhaus':lambda:src.urlhaus(q)}
        else:
            _,names=ar.resolve(q,docs)
            tasks={'Malpedia':lambda:src.malpedia(q),'OTX':lambda:src.pulses(names[0],names),'RansomLook':src.posts,'ransomware.live':src.live_posts}
            if not any(d['category']=='Profile' and not d.get('starter') for d in docs):
                tasks['MITRE ATT&CK']=src.attack
            tasks['Malpedia bibliography']=lambda:src.bibliography(names)
            if normalized_input:=next((s for s in names[1:] if ar.normalized(s)==ar.normalized(q) and s!=names[0]),None):
                tasks['OTX · associated name']=lambda:src.pulses(normalized_input,names)
        def execute(tasks):
            with ThreadPoolExecutor(max_workers=4) as pool:
                jobs=[pool.submit(task,k,v) for k,v in tasks.items()]
                for job in as_completed(jobs):
                    results.append(job.result())
                    progress.update(results=list(results))
        execute(tasks)
        if mode in ('actor','daily','discover'):
            docs=ar.corpus()
            names=ar.resolve(q,docs)[1] if mode!='daily' else None
            urls=src.discovery_candidates(docs,names)[:{'daily':10,'actor':8,'discover':14}[mode]]
            def retrieve(url):
                d=src.article(url,budget)
                if names and not ar.relevant(d,names):return []
                return d
            execute({f'Research {i+1} · {urlsplit(u).hostname}':(lambda v=u:retrieve(v))
                     for i,u in enumerate(urls)})
            # Only one hop to linked PDFs, restricted to the same publisher registry.
            if names:
                current=ar.corpus()
                pdfs=[u for u in src.discovery_candidates(current,names) if u.lower().endswith('.pdf') and u not in urls]
                execute({f'PDF {i+1} · {urlsplit(u).hostname}':(lambda v=u:retrieve(v))
                         for i,u in enumerate(pdfs[:3])})
        with ar.connect() as db:
            db.execute('INSERT INTO runs(started,topic,results) VALUES (?,?,?)',
                     (started,{'daily':'Daily','article':'Publication','batch':'Publications','telegram':'Local reader'}.get(mode,q),json.dumps(results)))
        if mode=='daily':
            # 2.6 B2: watched actors, after the daily feeds, in the same job and lock. One actor failing never stops the others.
            def watch_stage(line):progress['stage']=line
            try:watched=watch.run(watch_stage)
            except Exception as e:results.append(dict(name='Watchlist',status=reason(e),count=0,added=0))
    except Exception as e:
        results.append(dict(name='Collection',status=reason(e),count=0,added=0))
        if history_id:
            try:logbook.partial(history_id,'Incomplete')
            except Exception:
                results.append(dict(name='History',status='Storage failure',count=0,added=0))
                history_id=None
    finally:
        progress={'running':False,'job':'collect','results':results,'history_id':history_id,'trace':progress.get('trace') if mode in discovery.LIMITS else None}
        progress['watch']=watched
        lock.release()

@app.get('/api/status')
def status():
    return progress

@app.get('/api/overview')
def overview():
    docs=ar.corpus()
    iocs=ar.inventory(docs)
    with ar.connect() as db:
        reports=[dict(r) for r in db.execute('SELECT id,created,name FROM reports ORDER BY id DESC')]
        runs=[dict(r) for r in db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 15')]
        daily=db.execute("SELECT started FROM runs WHERE topic='Daily' ORDER BY id DESC LIMIT 1").fetchone()
    for r in runs:r['results']=json.loads(r['results'])
    return dict(token=token, ai='Kimi' if os.getenv('AI_PROVIDER','').lower()=='kimi' and os.getenv('KIMI_API_KEY') else '',
        feeds=list(src.FEEDS), publishers=sorted(set(src.PUBLISHERS.values())), brave=src.brave_configured(),
        key_status={k:bool(os.getenv(k,'').strip()) for k in ('KIMI_API_KEY','BRAVE_SEARCH_API_KEY','RANSOMWARE_LIVE_API_KEY',
                    'OTX_API_KEY','ABUSECH_AUTH_KEY','GREYNOISE_API_KEY','VIRUSTOTAL_API_KEY','URLSCAN_API_KEY',
                    'TELEGRAM_API_ID','TELEGRAM_API_HASH','TELEGRAM_CHANNELS')},
        lookups={k:bool(os.getenv(v)) for k,v in {'noise':'GREYNOISE_API_KEY','bazaar':'ABUSECH_AUTH_KEY','urlscan':'URLSCAN_API_KEY'}.items()},vt=bool(os.getenv('VIRUSTOTAL_API_KEY')),
        reader=bool(config.TELEGRAM_CHANNELS and config.TELEGRAM_API_ID and config.TELEGRAM_API_HASH),
        topics=sorted(set([d['title'] for d in ar.catalog(docs)]+[d['subject'] for d in docs if d.get('subject')]+
                            [a for d in ar.catalog(docs) for a in d.get('aliases',[])]+['The Gentlemen'])),
        groups=len(ar.catalog(docs)),count=len(docs),ioc_count=len(iocs),approved=sum(r['status']=='Approved' for r in iocs),
        triage=triage.overview(iocs),  # 2.6 C1 (module imported in the 2.6 C block below)
        latest=daily[0] if daily else None,reports=reports,runs=runs,
        watch_changes=watch.recent(),  # 2.6 B2
        news=[{k:d.get(k) for k in ('id','title','url','date','summary','category','source','first','checked','unreviewed')}
              for d in sorted(docs,key=lambda x:x['date'],reverse=True) if d['category']!='Feed'],
        starter=all(d.get('starter') or d.get('bundled') for d in docs))

@app.post('/api/collect')
def collect(a:Action):
    global progress
    q=a.q.strip()
    if a.mode not in discovery.LIMITS and a.mode not in ('daily','actor','family','article','batch','discover','brave','telegram'): raise HTTPException(400,'Invalid collection mode')
    if a.mode=='article' and not src.approved(q): raise HTTPException(400,'Choose a supported HTTPS publication URL')
    if a.mode=='batch':
        if not a.urls or not any(src.approved(u) for u in a.urls):
            raise HTTPException(400,'No recognized direct links. Use online research for new publishers or import a local PDF.')
        a.urls=list(dict.fromkeys(src.canonical(u) if src.approved(u) else 'rejected-'+str(i) for i,u in enumerate(a.urls)))
    if a.mode=='brave' and not src.brave_configured():
        raise HTTPException(400,'Set BRAVE_SEARCH_API_KEY in .env and restart Mnemorvus.')
    if a.mode in discovery.LIMITS or a.mode in ('actor','family','discover','brave'):
        if len(q)>100 or not 2<=len(ar.normalized(q))<=100: raise HTTPException(400,'Enter a specific actor or family')
        try: ar.resolve(q,ar.corpus())
        except ValueError as e: raise HTTPException(400,str(e))
    if not lock.acquire(blocking=False): raise HTTPException(409,'Collection is already running')
    uid=None
    try:
        if a.mode in discovery.LIMITS:uid=logbook.start(q,a.mode)
        progress={'running':True,'job':'collect','results':[],'history_id':uid}
        args=(q,a.mode,a.urls,a.value=='kimi',uid) if uid else (q,a.mode,a.urls)
        threading.Thread(target=work,args=args,daemon=True).start()
    except Exception as e:
        progress={'running':False,'results':[]}
        lock.release()
        if uid:logbook.partial(uid,'Incomplete')
        raise HTTPException(500,'Could not start investigation. Check local storage.') from e
    return progress

@app.get('/api/profile')
def profile(q:str):
    if len(q)>100 or not 2<=len(ar.normalized(q))<=100: raise HTTPException(400,'Enter a name of 2–100 characters')
    try: p=discovery.enrich_live(ar.profile(q.strip()))
    except ValueError as e: raise HTTPException(400,str(e))
    p['watched']=watch.watched(p['name'])  # 2.6 B2
    return p

@app.get('/api/investigations')
def investigations():
    return logbook.entries()

# ---- 2.6 B1/B2: what changed, watchlist ----
def _record(uid):
    with ar.connect() as db:
        r=db.execute('SELECT id,name,finished,started,payload FROM investigations WHERE id=?',(uid,)).fetchone()
    if not r or not r['payload']:raise HTTPException(404,'No saved snapshot for this record.')
    return r

@app.get('/api/changes')
def what_changed(a:str='',b:str='',q:str=''):
    if a or b:
        if not re.fullmatch(r'[0-9]{1,12}',a) or not re.fullmatch(r'[0-9]{1,12}',b):
            raise HTTPException(400,'Choose two History records')
        x,y=_record(int(a)),_record(int(b))
        if ar.normalized(x['name'])!=ar.normalized(y['name']):raise HTTPException(400,'These records are about different subjects')
        x,y=sorted((x,y),key=lambda r:(r['finished'] or r['started'] or '',r['id']))
        try:old,new=logbook.unpack(x['payload']),logbook.unpack(y['payload'])
        except Exception:raise HTTPException(404,'No saved snapshot for this record.')
        return changes.diff(old,new)
    if not q.strip():raise HTTPException(400,'Choose two History records or a subject')
    p=profile(q)
    prev=changes.previous(p['name'])
    if not prev:return changes.empty(p['name'],dict(id=None,captured=p.get('created')))
    return changes.diff(prev[1],p)

class WatchAction(BaseModel):
    q:str=Field(default='',max_length=200)
    on:bool=True
    kimi:bool|None=None
    brave:bool|None=None

@app.get('/api/watch')
def watchlist():
    return watch.listing()

@app.post('/api/watch')
def watch_change(a:WatchAction):
    q=a.q.strip()
    if len(q)>100 or not 2<=len(ar.normalized(q))<=100:raise HTTPException(400,'Enter a name of 2–100 characters')
    try:return watch.change(q,a.on,a.kimi,a.brave)
    except ValueError as e:raise HTTPException(400,str(e))

@app.get('/api/investigations/{uid}')
def investigation(uid:int):
    p=logbook.read(uid)
    if p is None:raise HTTPException(404,'No saved snapshot for this run yet.')
    return p

@app.post('/api/investigations')
def local_investigation(a:Action):
    p=profile(a.q.strip())
    uid=logbook.start(p['query'],'local')
    try:
        logbook.finish(uid,p)
    except Exception as e:
        logbook.partial(uid,'Incomplete')
        raise HTTPException(500,'Unable to save local snapshot. Check available storage.') from e
    return {'id':uid}

@app.get('/api/iocs')
def iocs():
    return ar.inventory(ar.corpus())

@app.post('/api/review')
def review(a:Action):
    if a.mode not in ('Pending','Approved','Rejected') or not any(i['value']==a.value for i in iocs()):
        raise HTTPException(400,'Unknown indicator or verdict')
    with ar.connect() as db:
        db.execute('INSERT OR REPLACE INTO decisions VALUES(?,?,?)',(a.value,a.mode,ar.now()))
        # 2.6 C1: a manual review replaces any automatic approval for good.
        db.execute('UPDATE triage SET auto=0 WHERE value=?',(a.value,))
    return {'status':a.mode}

@app.get('/api/export')
def export():
    return Response(ar.export_csv(iocs()),media_type='text/csv',headers={'Content-Disposition':'attachment; filename=approved-iocs.csv'})

@app.post('/api/vt')
def vt(a:Action):
    try: return src.vt(a.value)
    except Exception as e: raise HTTPException(400,reason(e))

@app.post('/api/pdf')
async def local_pdf(request:Request,title:str='',published:str=''):
    if request.headers.get('content-type')!='application/pdf' or len(title)>200:
        raise HTTPException(400,'Choose one PDF and a short title.')
    if published:
        try:published=date.fromisoformat(published).isoformat()
        except ValueError:raise HTTPException(400,'Check publication date')
    if not lock.acquire(blocking=False):raise HTTPException(409,'Wait for collection to finish')
    try:
        data=bytearray()
        async for chunk in request.stream():
            if len(data)+len(chunk)>pdf_reader.MAX_BYTES:raise HTTPException(413,'The PDF exceeds 12 MB')
            data.extend(chunk)
        doc=await asyncio.to_thread(pdf_reader.from_pdf,bytes(data),label=title,published=published)
        with ar.connect() as db:ar.persist(db,[doc])
        return dict(title=doc['title'],pages=doc['pages'],partial=doc['partial'],count=len(doc['iocs']))
    except ValueError as error:raise HTTPException(400,str(error))
    finally:lock.release()

PAGE_MAX=5*1024*1024
def multipart(ctype,body):
    """Fields of a multipart/form-data body: {name: (bytes, filename or None, content type)}. Text only, no files written."""
    m=re.search(r'boundary=(?:"([^"]{1,200})"|([^\s;]{1,200}))',ctype)
    if not m:raise ValueError('Choose a saved .html page and enter its public https address.')
    sep=b'--'+(m.group(1) or m.group(2)).encode('latin-1')
    fields={}
    for chunk in body.split(sep)[1:]:
        if chunk.startswith(b'--'):break
        head,found,content=chunk.partition(b'\r\n\r\n')
        if not found:continue
        if content.endswith(b'\r\n'):content=content[:-2]
        disp=re.search(rb'(?im)^content-disposition:\s*form-data\s*;(.*)$',head)
        name=disp and re.search(rb'(?:^|;)\s*name="([^"]{0,100})"',disp.group(1))
        if not name:continue
        filename=re.search(rb'(?:^|;)\s*filename="([^"]{0,300})"',disp.group(1))
        kind=re.search(rb'(?im)^content-type:\s*([^\r\n;]+)',head)
        fields.setdefault(name.group(1).decode('latin-1'),(content,filename.group(1).decode('utf8','replace') if filename else None,
                          kind.group(1).decode('latin-1').strip().lower() if kind else ''))
    return fields

@app.post('/api/page')
async def saved_page(request:Request):
    ctype=request.headers.get('content-type','')
    if not ctype.lower().startswith('multipart/form-data'):
        raise HTTPException(400,'Choose a saved .html page and enter its public https address.')
    if not lock.acquire(blocking=False):raise HTTPException(409,'Wait for collection to finish')
    try:
        body=bytearray()
        async for chunk in request.stream():
            if len(body)+len(chunk)>PAGE_MAX+65536:raise HTTPException(413,'The saved page exceeds 5 MB')
            body.extend(chunk)
        fields=multipart(ctype,bytes(body))
        url=fields.get('url',(b'',None,''))[0].decode('utf8','replace').strip()
        data,name,kind=fields.get('file',(b'',None,''))
        if not url.lower().startswith('https://') or len(url)>2000:raise ValueError("Enter the page's public https address.")
        if not name or not re.search(r'\.html?$',name,re.I) or kind not in ('','text/html','application/xhtml+xml','application/octet-stream'):
            raise ValueError('Unsupported file. Choose a saved .html or .htm page.')
        if len(data)>PAGE_MAX:raise HTTPException(413,'The saved page exceeds 5 MB')
        doc=await asyncio.to_thread(src.saved_page,url,data)
        with ar.connect() as db:ar.persist(db,[doc])
        return dict(saved=1,title=doc['title'],source=doc['source'],url=doc['url'],passages=len(doc.get('passages',[])))
    except ValueError as error:raise HTTPException(400,str(error))
    finally:lock.release()

@app.post('/api/lookup')
def lookup(a:Action):
    if not any(r['value']==a.value for r in iocs()):raise HTTPException(400,'Select an archived indicator')
    try:return {'context':src.lookup(a.mode,a.value)}
    except Exception as e:raise HTTPException(400,reason(e))

@app.get('/api/kev')
def kev(q:str=''):
    with ar.connect() as db:
        row=db.execute("SELECT v FROM state WHERE k='kev'").fetchone()
    catalog=json.loads(row[0]) if row else {}
    hits=[dict(value=k,**v) for k,v in catalog.get('entries',{}).items()
          if q.casefold() in (k+' '+v['vulnerabilityName']+' '+v['product']+' '+v['vendorProject']).casefold()]
    return dict(checked=catalog.get('checked',''),count=len(hits),rows=sorted(hits,key=lambda x:x['dateAdded'],reverse=True)[:40])

@app.post('/api/reader')
def search(a:Action):
    return reader.search(a.q) if a.q.strip() else []

@app.post('/api/save')
def save(a:Action):
    report=profile(a.q)
    if not report['docs']: raise HTTPException(400,'No evidence to archive')
    if a.mode=='ai':
        note=''
        try:
            r=extract.run(report,6)
            if r['error']:note='Tradecraft extraction incomplete. '+r['error']+'.'
            report=profile(a.q)
        except Exception as e:note='Tradecraft extraction unavailable. '+reason(e)+'.'
        report['ai']=[]
        report.pop('warning',None)
        try:
            report['ai']=ranking.assess(report)
            report['provider']=os.getenv('AI_PROVIDER')
        except Exception as e:
            why=reason(e)
            if isinstance(e,ValueError):
                why='No eligible public research' if str(e)=='No public research' else 'The draft or its citations failed validation'
            report['warning']='Kimi assessment unavailable. '+why+'. Local evidence retained.'
        if note:report['warning']=(report.get('warning','')+' '+note).strip()
    with ar.connect() as db:
        uid=db.execute('INSERT INTO reports(created,name,payload) VALUES(?,?,?)',
                   (ar.now(),report['name'],json.dumps(report))).lastrowid
    return {'id':uid}

def extracting(q,name):
    global progress
    r=dict(requested=0,stored=0,failed=0,items=0,returned=0,error='',errors={});history_id=None;rows=[]
    try:
        def stage(line):progress['stage']=line
        r=extract.run(profile(q),8,stage)
        r['summary']=extract.summary(r)
        discovery.note_extraction(name,r['summary'])
        status='Up to date' if not r['requested'] else ('Partial' if r['failed'] else 'OK') if r['stored'] else r['error']
        rows=[dict(name='Kimi extraction',status=status,count=r['items'],added=r['stored'])]
        if r['requested']:
            # A new History entry. Earlier entries keep the evidence they were saved with.
            uid=logbook.start(name,'extract')
            try:
                if logbook.finish(uid,discovery.enrich_live(ar.profile(q))):history_id=uid
            except Exception:
                rows.append(dict(name='History',status='Storage failure',count=0,added=0))
                try:logbook.partial(uid,'Incomplete')
                except Exception:pass
    except Exception as e:
        why=e.detail if isinstance(e,HTTPException) else reason(e)
        r=dict(requested=0,stored=0,failed=0,items=0,returned=0,error=why,errors={},summary='No result · '+why)
        rows=[dict(name='Kimi extraction',status=why,count=0,added=0)]
    finally:
        progress={'running':False,'job':'extract','subject':name,'extract':r,'history_id':history_id,'results':rows}
        lock.release()

@app.post('/api/extract')
def extract_facts(a:Action):
    global progress
    if os.getenv('AI_PROVIDER','').lower()!='kimi' or not os.getenv('KIMI_API_KEY'):
        raise HTTPException(400,'Kimi is not configured. Set AI_PROVIDER=kimi and KIMI_API_KEY in .env and restart Mnemorvus.')
    q=a.q.strip()
    if len(q)>100 or not 2<=len(ar.normalized(q))<=100: raise HTTPException(400,'Enter a name of 2–100 characters')
    try:name=ar.resolve(q,ar.corpus())[1][0]
    except ValueError as e:raise HTTPException(400,str(e))
    if not lock.acquire(blocking=False):raise HTTPException(409,'Wait for collection to finish')
    try:
        progress={'running':True,'job':'extract','subject':name,'stage':'Kimi · extracting tradecraft','results':[]}
        threading.Thread(target=extracting,args=(q,name),daemon=True).start()
    except Exception as e:
        progress={'running':False,'results':[]}
        lock.release()
        raise HTTPException(500,'Could not start extraction. Check local storage.') from e
    return progress

@app.get('/api/saved/{uid}')
def saved(uid:int):
    with ar.connect() as db:
        r=db.execute('SELECT payload FROM reports WHERE id=?',(uid,)).fetchone()
    if not r: raise HTTPException(404,'Unknown snapshot')
    return json.loads(r[0])

# ---------------------------------------------------------------------------------------------------------------
# 2.6 C1: indicator triage with VirusTotal. C2: hunt pack.
import triage
import hunt

class TriageRequest(BaseModel):
    q:str=Field(default='',max_length=2048)
    limit:int=40

def subject_of(q):
    if len(q)>100 or not 2<=len(ar.normalized(q))<=100: raise HTTPException(400,'Enter a name of 2–100 characters')
    try:return ar.resolve(q,ar.corpus())[1][0]
    except ValueError as e:raise HTTPException(400,str(e))

def triaging(q,name,limit):
    global progress
    r=dict(checked=0,approved=0,unknown=0,left=0,stopped='')
    try:
        def stage(line):progress['stage']=line
        rows=ar.profile(q)['iocs'] if q else ar.inventory(ar.corpus())
        r=triage.run(rows,limit,stage)
    except Exception as e:
        r=dict(r,stopped=discovery.why(e))
        r['summary']=triage.summary(r)
    finally:
        progress={'running':False,'job':'triage','subject':name,'triage':r,
                  'results':[dict(name='VirusTotal triage',status=r['stopped'] or 'OK',count=r['checked'],added=r['approved'])]}
        lock.release()

@app.post('/api/triage')
def start_triage(a:TriageRequest):
    global progress
    if not os.getenv('VIRUSTOTAL_API_KEY','').strip():
        raise HTTPException(400,'Set VIRUSTOTAL_API_KEY in .env and restart Mnemorvus.')
    if not 1<=a.limit<=120:raise HTTPException(400,'Choose between 1 and 120 lookups')
    q=a.q.strip();name=subject_of(q) if q else ''
    if not lock.acquire(blocking=False):raise HTTPException(409,'Wait for the running job to finish')
    try:
        triage.stop.clear()
        progress={'running':True,'job':'triage','subject':name,'stage':'VirusTotal · starting','results':[]}
        threading.Thread(target=triaging,args=(q,name,a.limit),daemon=True).start()
    except Exception as e:
        progress={'running':False,'results':[]}
        lock.release()
        raise HTTPException(500,'Could not start triage. Check local storage.') from e
    return progress

@app.post('/api/triage/stop')
def stop_triage():
    # Takes effect after the current lookup. Does nothing when no triage job runs.
    if progress.get('running') and progress.get('job')=='triage':
        triage.stop.set();progress['stopping']=True
    return progress

def hunting(q,name):
    global progress
    r=dict(kept=0,dropped=0,summary='',error='')
    try:
        kept,dropped=hunt.drafts(ar.profile(q))
        if kept:hunt.store(name,kept,dropped)
        r=dict(kept=len(kept),dropped=dropped,summary=hunt.summary(len(kept),dropped),error='')
    except Exception as e:
        why='Key missing' if isinstance(e,src.NoKey) else discovery.why(e)
        r=dict(kept=0,dropped=0,summary='No hunts drafted · '+why,error=why)
    finally:
        progress={'running':False,'job':'hunt','subject':name,'hunt':r,
                  'results':[dict(name='Kimi hunt drafts',status=r['error'] or 'OK',count=r['kept'],added=r['kept'])]}
        lock.release()

@app.get('/api/hunt')
def hunt_pack(q:str):
    q=q.strip();subject_of(q)
    try:return hunt.pack(ar.profile(q))
    except ValueError as e:raise HTTPException(400,str(e))

@app.post('/api/hunt')
def start_hunt(a:Action):
    global progress
    if not hunt.kimi_ready():
        raise HTTPException(400,'Kimi is not configured. Set AI_PROVIDER=kimi and KIMI_API_KEY in .env and restart Mnemorvus.')
    q=a.q.strip();name=subject_of(q)
    if not hunt.choose(ar.profile(q)):
        raise HTTPException(400,'No technique with a supporting quote yet. Run Extract tradecraft first.')
    if not lock.acquire(blocking=False):raise HTTPException(409,'Wait for the running job to finish')
    try:
        progress={'running':True,'job':'hunt','subject':name,'stage':'Kimi · drafting hunts','results':[]}
        threading.Thread(target=hunting,args=(q,name),daemon=True).start()
    except Exception as e:
        progress={'running':False,'results':[]}
        lock.release()
        raise HTTPException(500,'Could not start hunt drafting. Check local storage.') from e
    return progress

if __name__=='__main__':
    import uvicorn
    uvicorn.run(app,host='0.0.0.0' if os.getenv('CONTAINER') else '127.0.0.1',port=8501,access_log=False)
