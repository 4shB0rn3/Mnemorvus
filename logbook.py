"""Durable per-investigation snapshots. No HTTP clients or provider calls."""
import json
import zlib
import archive as ar
import discovery
import changes

META='id,query,name,mode,started,finished,status,documents,indicators,has_ai,queries'

def pack(p):
    return zlib.compress(json.dumps(p,ensure_ascii=False,separators=(',',':')).encode(),4)

def unpack(binary):
    return json.loads(zlib.decompress(binary))

def start(q,mode,started=None):
    with ar.connect() as db:
        return db.execute("INSERT INTO investigations(query,name,mode,started,status) VALUES(?,?,?,?,'Running')",
                          (q,q,mode,started or ar.now())).lastrowid

def checkpoint(uid,trace):
    with ar.connect() as db:
        db.execute("UPDATE investigations SET checkpoint=?,queries=? WHERE id=? AND status='Running'",
                   (pack(trace),len(trace['queries']),uid))

def finish(uid,report,status='Saved'):
    # A local lookup or an extraction can display an earlier discovery trace, but used no new queries.
    trace=report.get('discovery') or {}
    with ar.connect() as db:
        row=db.execute("SELECT query,started,mode FROM investigations WHERE id=? AND status='Running'",(uid,)).fetchone()
        if row is None:return False
        n=0 if row['mode'] in ('local','extract') else len(trace.get('queries',[]))
        captured=ar.now()
        frozen=dict(report, snapshot=dict(id=uid,status=status,captured=captured,queries=n,**dict(row)))
        # 2.6 C2: the full hunt pack, when it has at least one query. Never blocks the save.
        try:
            import hunt
            hunt.freeze(frozen)
        except Exception:frozen.pop('hunt',None)
        # 2.6 B1: what changed since the previous Saved record of this subject. Never blocks the save.
        frozen.pop('since',None);note=None
        try:
            prev=changes.previous(report['name'],uid)
            if prev:
                frozen['since']=changes.since(prev[0],prev[1],frozen);note=frozen['since']['summary']
        except Exception:pass
        db.execute("""UPDATE investigations SET name=?,finished=?,status=?,documents=?,indicators=?,has_ai=?,
                      queries=?,payload=?,checkpoint=NULL,note=? WHERE id=?""",
                   (report['name'],captured,status,len(report['docs']),len(report['iocs']),bool(report['ai']),n,pack(frozen),note,uid))
        return True

def partial(uid,reason='Interrupted'):
    with ar.connect() as db:
        row=db.execute("SELECT * FROM investigations WHERE id=? AND status='Running'",(uid,)).fetchone()
    if not row:return
    try:
        # Do not attach a different run's cached Kimi results.
        p=ar.profile(row['query'])
        if row['checkpoint']:
            t=unpack(row['checkpoint'])
            if t.get('stage')=='Complete':
                cached=discovery.enrich_live(dict(p))
                if discovery.same_run(cached.get('discovery'),t):p=cached
            p['discovery']=t
        finish(uid,p,reason)
    except Exception:
        with ar.connect() as db:
            db.execute("UPDATE investigations SET status='Unavailable',finished=? WHERE id=? AND status='Running'",(ar.now(),uid))

def entries():
    with ar.connect() as db:
        rows=[dict(r) for r in db.execute(f'SELECT {META},note FROM investigations ORDER BY started DESC,id DESC')]
    # 2.6 B1: "since" only on records saved with a comparison.
    for r in rows:
        note=r.pop('note')
        if note is not None:r['since']=note
    return rows

def read(uid):
    with ar.connect() as db:
        r=db.execute('SELECT payload FROM investigations WHERE id=?',(uid,)).fetchone()
    return unpack(r[0]) if r and r[0] else None

def recover():
    """On single-user server startup, preserve unfinished runs and recover v2.3 traces once."""
    with ar.connect() as db:
        interrupted=db.execute("SELECT id FROM investigations WHERE status='Running'").fetchall()
        legacy=[] if db.execute("SELECT 1 FROM state WHERE k='history-v24'").fetchone() else db.execute(
            "SELECT k,v FROM state WHERE k LIKE 'research23-%'").fetchall()
    for r in interrupted:partial(r['id'])
    if legacy:
        with ar.connect() as db:
            topics=[r[0] for r in db.execute('SELECT DISTINCT topic FROM runs ORDER BY started DESC')]
        for key,raw in legacy:
            try:
                t=json.loads(raw)['trace']
                terms=[item['term'] for item in t['queries']]+topics
                q=next((name for name in terms if discovery.state_key(name)==key),None)
                if not q:
                    docs=ar.corpus()
                    for term in terms:
                        try: name=ar.resolve(term,docs)[1][0]
                        except ValueError:continue
                        if discovery.state_key(name)==key:
                            q=term
                            break
                if not q:continue
                p=discovery.enrich_live(ar.profile(q))
                if p.get('discovery')!=t:continue
                with ar.connect() as db:
                    uid=db.execute("""INSERT OR IGNORE INTO investigations(query,name,mode,started,status,legacy)
                        VALUES(?,?,?,?,'Running',?)""",(q,p['name'],t['mode'],t['started'],key)).lastrowid
                if uid:finish(uid,p,'Reconstructed')
            except (ValueError,TypeError,KeyError,IndexError):
                continue
    with ar.connect() as db:
        db.execute("INSERT OR IGNORE INTO state VALUES('history-v24','yes')")
