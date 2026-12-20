"""Indicator triage with VirusTotal. Only the indicator value is sent; nothing is uploaded.

Manual versus automatic: the user's own decisions live in `decisions` (Approved, Rejected, or an explicit
'Pending' row written when the user resets an indicator). Triage never writes there. It stores VirusTotal's
counts in `triage` and sets `triage.auto=1` when a rule approves the value. A row is shown as Approved when a
manual decision says so, or when no manual decision row exists, `triage.auto=1` and the stored counts still meet the
current rule. Any manual review clears `auto`, and the job never looks up or approves a value that has a manual
decision row, so a reset sticks.
"""
import base64
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
import httpx
from archive import connect, now
from sources import fetch, key, NoKey

VT='https://www.virustotal.com/api/v3/'
ENDPOINT={'MD5':'files','SHA-1':'files','SHA-256':'files','IPv4':'ip_addresses','Domain':'domains','URL':'urls'}
HASHES=('MD5','SHA-1','SHA-256')
THRESHOLD=5
PACE=16          # seconds between lookups (free tier: 4 per minute)
DAILY=450        # lookups per UTC day (free tier allows 500)
FRESH=timedelta(days=7)
COUNTS=('malicious','suspicious','harmless','undetected')
STOP_CODES=(401,403,429)
stop=threading.Event()

def qualifies(kind,stats,publishers):
    """The local approval rule. Never rejects."""
    if not stats or not stats.get('found') or stats.get('malicious',0)<THRESHOLD:return False
    return kind in ENDPOINT and publishers>=1

def ident(kind,value):
    if kind=='URL':
        # VirusTotal's URL identifier: unpadded url-safe base64 of the URL.
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
    return quote(value,safe='')

def lookup(kind,value):
    """VirusTotal counts. HTTP 404 means VirusTotal has no record: found False, not an error."""
    if kind not in ENDPOINT:raise ValueError('Unsupported indicator')
    try:
        r=fetch(VT+ENDPOINT[kind]+'/'+ident(kind,value),headers={'x-apikey':key('VIRUSTOTAL_API_KEY')},cap=2_000_000)
    except httpx.HTTPStatusError as e:
        if e.response.status_code==404:return dict({k:0 for k in COUNTS},found=False)
        raise
    s=r['data']['attributes'].get('last_analysis_stats') or {}
    return dict({k:int(s.get(k) or 0) for k in COUNTS},found=True)

def load(db):
    try:rows=db.execute('SELECT value,stats,checked,auto FROM triage').fetchall()
    except Exception:return {}
    return {r[0]:dict(stats=json.loads(r[1] or '{}'),checked=r[2] or '',auto=bool(r[3])) for r in rows}

def fresh(t,at=None):
    if not t or not t['checked']:return False
    try:return datetime.fromisoformat(t['checked'])>(at or datetime.now(timezone.utc))-FRESH
    except ValueError:return False

def view(t):
    s=t['stats']
    return dict({k:int(s.get(k,0)) for k in COUNTS},checked=t['checked'][:10],found=bool(s.get('found')))

def annotate(rows,states):
    """Called by archive.inventory for every indicator listing: adds `vt` and applies automatic approval."""
    with connect() as db:found=load(db)
    for r in rows:
        t=found.get(r['value'])
        r['vt']=view(t) if t else None
        # Re-check the current rule: approvals stored under an older rule are not trusted.
        if t and t['auto'] and r['value'] not in states and r['status']=='Pending' and qualifies(r['kind'],t['stats'],r.get('publishers',0)):
            r['status']='Approved';r['auto']=True

def manual(db):
    return {r[0] for r in db.execute('SELECT value FROM decisions')}

def candidates(rows):
    """Pending rows without a manual decision and without a fresh result, most-cited first."""
    with connect() as db:
        states=manual(db);found=load(db)
    at=datetime.now(timezone.utc)
    out=[r for r in rows if r['kind'] in ENDPOINT and r['status']=='Pending' and r['value'] not in states
         and not fresh(found.get(r['value']),at)]
    # Values that could be approved come first. A value no publisher cites can never be approved, so it waits.
    return sorted(out,key=lambda r:(r.get('publishers',0)>=1,r.get('publishers',0),r.get('groups',0),len(r.get('sources',[]))),reverse=True)

def today():
    return datetime.now(timezone.utc).date().isoformat()

def used(db=None):
    def read(db):
        row=db.execute("SELECT v FROM state WHERE k='vt-daily'").fetchone()
        data=json.loads(row[0]) if row else {}
        return data.get('count',0) if data.get('day')==today() else 0
    if db is not None:return read(db)
    with connect() as db:return read(db)

def bump():
    with connect() as db:
        n=used(db)+1
        db.execute("INSERT OR REPLACE INTO state VALUES('vt-daily',?)",(json.dumps(dict(day=today(),count=n)),))
    return n

def pause(seconds):
    # Short slices so a stop request is honoured during the wait.
    left=seconds
    while left>0:
        if stop.is_set():return
        step=min(1,left)
        time.sleep(step);left-=step

def save(value,kind,stats,publishers):
    auto=qualifies(kind,stats,publishers)
    with connect() as db:
        # The user may have reviewed the value while this lookup ran. Their decision wins.
        db.execute("""INSERT OR REPLACE INTO triage(value,stats,checked,auto)
                      VALUES(?,?,?,CASE WHEN ? AND NOT EXISTS(SELECT 1 FROM decisions WHERE value=?) THEN 1 ELSE 0 END)""",
                   (value,json.dumps(stats),now(),int(auto),value))
        return bool(db.execute('SELECT auto FROM triage WHERE value=?',(value,)).fetchone()[0])

def summary(r):
    return f"{r['checked']} checked · {r['approved']} approved · {r['unknown']} unknown to VirusTotal · {r['left']} left"

def run(rows,limit=40,stage=None):
    """Look up to `limit` candidates, one every PACE seconds. Returns the finished `progress['triage']` dict."""
    from discovery import why
    todo_all=candidates(rows)
    todo=todo_all[:max(1,min(120,int(limit)))]
    out=dict(checked=0,approved=0,unknown=0,left=0,stopped='')
    failures=0
    for i,r in enumerate(todo):
        if stop.is_set():out['stopped']='Stopped';break
        if used()>=DAILY:out['stopped']='Daily limit reached';break
        if i:
            pause(PACE)
            if stop.is_set():out['stopped']='Stopped';break
        if stage:stage(f'VirusTotal · {i+1} of {len(todo)}')
        bump()
        try:
            stats=lookup(r['kind'],r['value'])
        except NoKey:
            out['stopped']='Key missing';break
        except httpx.HTTPStatusError as e:
            if e.response.status_code in STOP_CODES:out['stopped']=why(e);break
            failures+=1
            if failures>=3:out['stopped']=why(e);break
            continue
        except Exception as e:
            failures+=1
            if failures>=3:out['stopped']=why(e);break
            continue
        failures=0
        out['checked']+=1;out['unknown']+=not stats['found']
        out['approved']+=save(r['value'],r['kind'],stats,r.get('publishers',0))
    out['left']=max(0,len(todo_all)-out['checked'])
    out['summary']=summary(out)
    return out

def overview(iocs):
    """`GET /api/overview` triage block. `pending` counts indicators awaiting a lookup."""
    with connect() as db:
        states=manual(db);found=load(db);n=used(db)
    at=datetime.now(timezone.utc)
    pending=sum(r['kind'] in ENDPOINT and r['status']=='Pending' and r['value'] not in states
                and not fresh(found.get(r['value']),at) for r in iocs)
    return dict(pending=pending,auto=sum(bool(r.get('auto')) for r in iocs),today=n,daily=DAILY)
