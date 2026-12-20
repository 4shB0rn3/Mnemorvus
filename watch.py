"""Watchlist: at most 10 actors re-checked inside the daily "Collect latest" job.
A re-check reuses discovery.investigate with small budgets and is saved to History only when something changed."""
import json
import os
from datetime import datetime, timezone, timedelta
import archive as ar
import changes
import discovery
import logbook

LIMIT=10
CEILING=30          # Kimi requests for the whole watchlist in one collection
READS=6
EXTRACT=4
HOURS=20
GONE='No longer resolves to a profile'
CAPPED='Kimi off · watchlist limit of '+str(CEILING)+' Kimi requests reached'

def kimi_configured():
    return os.getenv('AI_PROVIDER','').lower()=='kimi' and bool(os.getenv('KIMI_API_KEY'))

def _row(r):
    try:last=json.loads(r['result']) if r['result'] else None
    except ValueError:last=None
    return dict(name=r['name'],label=r['label'],added=r['added'],kimi=bool(r['kimi']),brave=bool(r['brave']),
                checked=r['checked'],last=last)

def items():
    with ar.connect() as db:
        return [_row(r) for r in db.execute('SELECT * FROM watch ORDER BY label COLLATE NOCASE,name')]

def listing():
    return dict(limit=LIMIT,items=items())

def resolve(q):
    """The profile name q resolves to. ValueError when there is no profile for it."""
    p=ar.profile(q)
    if not p.get('docs'):raise ValueError('No profile found for this name')
    return p['name']

def watched(name):
    with ar.connect() as db:
        return bool(db.execute('SELECT 1 FROM watch WHERE name=?',(ar.normalized(name),)).fetchone())

def change(q,on,kimi=None,brave=None):
    """Add, update or remove one actor. Raises ValueError with a message for the user. Never touches History."""
    q=' '.join(str(q or '').split())
    if not on:
        keys={ar.normalized(q)}
        try:keys.add(ar.normalized(resolve(q)))
        except ValueError:pass
        with ar.connect() as db:
            for k in keys:db.execute('DELETE FROM watch WHERE name=?',(k,))
        return listing()
    label=resolve(q)
    name=ar.normalized(label)
    with ar.connect() as db:
        row=db.execute('SELECT * FROM watch WHERE name=?',(name,)).fetchone()
        if row is None:
            if db.execute('SELECT COUNT(*) FROM watch').fetchone()[0]>=LIMIT:
                raise ValueError('Watchlist is limited to '+str(LIMIT)+' actors')
            db.execute('INSERT INTO watch(name,label,added,kimi,brave,checked,result) VALUES(?,?,?,?,?,NULL,NULL)',
                       (name,label,ar.now(),int(kimi_configured() if kimi is None else bool(kimi)),int(bool(brave))))
        else:
            db.execute('UPDATE watch SET kimi=?,brave=? WHERE name=?',
                       (int(row['kimi'] if kimi is None else bool(kimi)),int(row['brave'] if brave is None else bool(brave)),name))
    return listing()

def _when(s):
    try:
        t=datetime.fromisoformat(s)
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except (TypeError,ValueError):return None

def due(row,now=None):
    t=_when(row['checked'])
    return t is None or t<=(now or datetime.now(timezone.utc))-timedelta(hours=HOURS)

def _discard(uid):
    with ar.connect() as db:db.execute("DELETE FROM investigations WHERE id=? AND status='Running'",(uid,))

def recheck(row,left):
    """One actor. Returns (result, Kimi requests used). Never raises."""
    result=dict(history_id=None,summary='',total=0,error='')
    used=0
    started=ar.now()
    try:
        try:label=resolve(row['label'])
        except ValueError:
            result['error']=GONE
            return result,0
        kimi=bool(row['kimi']) and kimi_configured()
        if kimi and left<=0:
            kimi=False;result['note']=CAPPED
        budget=dict(brave=bool(row['brave']),reads=READS,extract=min(EXTRACT,max(0,left-1)))
        prev=changes.previous(label)
        try:discovery.investigate(label,'quick',kimi,lambda trace,rows:None,budget)
        finally:used=budget.get('kimi',0)
        p=discovery.enrich_live(ar.profile(label))
        d=changes.diff(prev[1],p) if prev else None
        if d is not None and not d['total']:
            return result,used
        uid=logbook.start(label,'watch',started)
        try:
            if not logbook.finish(uid,p):raise ValueError('History record not saved')
        except Exception:
            _discard(uid)
            raise
        result.update(history_id=uid,summary=d['summary'] if d else 'Baseline saved',total=d['total'] if d else 0)
    except Exception as exc:
        result.update(history_id=None,summary='',total=0,error=discovery.why(exc))
    return result,used

def run(stage=None):
    """Re-check every watched actor not checked in the last 20 hours. Returns the collect job's `watch` list."""
    rows=[r for r in items() if due(r)]
    out=[];used=0
    for i,r in enumerate(rows,1):
        if stage:
            try:stage('Watchlist · '+r['label']+' · '+str(i)+' of '+str(len(rows)))
            except Exception:pass
        result,n=recheck(r,CEILING-used)
        used+=n
        try:
            with ar.connect() as db:
                db.execute('UPDATE watch SET checked=?,result=? WHERE name=?',(ar.now(),json.dumps(result),r['name']))
        except Exception:
            result['error']=result['error'] or 'Storage failure'
        out.append(dict(label=r['label'],**result))
    return out

def recent(days=7):
    """Watched actors whose last re-check found changes in the last `days` days, newest first."""
    since=datetime.now(timezone.utc)-timedelta(days=days)
    rows=[r for r in items() if r['last'] and r['last'].get('total') and (_when(r['checked']) or since)>since]
    rows.sort(key=lambda r:r['checked'],reverse=True)
    return [dict(label=r['label'],summary=r['last'].get('summary',''),total=r['last']['total'],
                 history_id=r['last'].get('history_id'),checked=r['checked']) for r in rows]
