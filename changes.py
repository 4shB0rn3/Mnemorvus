"""What changed between two profiles of the same subject. `diff` is pure: no database, no network.
The helpers below it read History records for the endpoints, logbook.finish and the watchlist."""
import re
from urllib.parse import urlsplit
import archive as ar

SECTIONS=(('reports','Reports'),('names','Names'),('techniques','Techniques'),('tools','Tools'),('malware','Malware'),
          ('platforms','Platforms'),('sectors','Sectors'),('countries','Countries'),('activity','Activity'),('cves','CVEs'),
          ('indicators','Indicators'),('judgments','Judgments'))
INTEL=('techniques','tools','malware','platforms','sectors','countries')
STRENGTH={'Catalog':0,'Low':1,'Moderate':2,'High':3}
CAP=200

def _list(v):return [x for x in v if isinstance(x,dict)] if isinstance(v,list) else []
def _dict(v):return v if isinstance(v,dict) else {}
def _s(v):return ' '.join(str(v or '').split())

def url_key(u):
    """Scheme, www. prefix, fragment and trailing slash do not make a different report."""
    u=_s(u)
    try:p=urlsplit(u if '//' in u else '//'+u)
    except ValueError:return u.casefold()
    host=(p.hostname or '').removeprefix('www.')
    return host+p.path.rstrip('/')+('?'+p.query if p.query else '')

def _ends(p):
    snap=_dict(p.get('snapshot'))
    return dict(id=snap.get('id'),captured=snap.get('captured') or p.get('created'))

def _item(label,detail='',ref=''):return dict(label=_s(label),detail=_s(detail),ref=str(ref or ''))

def _match(old,new):
    """old/new: lists of (keys, value). A value matches when any of its keys occurs on the other side.
    Returns (added, removed, pairs) with pairs = [(old value, new value)]."""
    index={}
    for i,(keys,_) in enumerate(old):
        for k in keys:index.setdefault(k,i)
    used=set();added=[];pairs=[]
    for keys,v in new:
        i=next((index[k] for k in keys if k in index and index[k] not in used),None)
        if i is None:
            if any(k in index for k in keys):continue      # a second copy of a report already matched
            added.append(v)
        else:
            used.add(i);pairs.append((old[i][1],v))
    # An old entry folded into a matched entry on the new side (now one of its aliases or addresses) was merged, not removed.
    later={k for keys,_ in new for k in keys}
    removed=[v for i,(keys,v) in enumerate(old) if i not in used and not any(k in later for k in keys)]
    return added,removed,pairs

def _dedupe(rows):
    seen=set();out=[]
    for keys,v in rows:
        if not keys or keys[0] in seen:continue
        seen.update(keys);out.append((keys,v))
    return out

def _reports(p):
    rows=[]
    for d in _list(p.get('docs')):
        if d.get('category')!='Research' or d.get('mention_only') or not d.get('url'):continue
        keys=[url_key(d['url'])]+[url_key(u) for u in (d.get('also') or []) if isinstance(u,str)]
        rows.append((keys,d))
    return _dedupe(rows)

def _report_item(d):
    detail=_s(d.get('date'))
    if d.get('archived'):detail=(detail+' · ' if detail else '')+'archived copy'
    return _item(' · '.join(x for x in (_s(d.get('source')),_s(d.get('title'))) if x),detail,d.get('id'))

def _names(p):
    rows=[]
    for a in p.get('aliases') or []:
        if isinstance(a,str) and ar.normalized(a):rows.append(([ar.normalized(a)],(a,'Associated name','')))
    for g in _list(p.get('name_links')):
        if g.get('expand') and ar.normalized(g.get('name','')):
            rows.append(([ar.normalized(g['name'])],(g['name'],'Reported alias',(g.get('docs') or [''])[0])))
    return _dedupe(rows)

def _entries(p,field):
    rows=[]
    for e in _list(_dict(p.get('intel')).get(field)):
        if field=='techniques':
            if not e.get('id'):continue
            keys=[str(e['id']).upper()]
        else:
            keys=[ar.normalized(x) for x in [e.get('label',''),*(e.get('aliases') or [])] if isinstance(x,str) and ar.normalized(x)]
        if keys:rows.append((keys,e))
    return _dedupe(rows)

def _entry_label(field,e):
    return (str(e.get('id'))+' · ' if field=='techniques' and e.get('label') else str(e.get('id') or '') if field=='techniques' else '')+_s(e.get('label'))

def _entry_item(field,e):
    conf=_s(e.get('confidence'))
    detail=' · '.join(x for x in (conf,_s(e.get('basis'))) if x)
    return _item(_entry_label(field,e),detail,(e.get('docs') or [''])[0])

def _activity(p):
    rows=[]
    for a in _list(_dict(p.get('intel')).get('activity')):
        k=_s(a.get('date'))+'|'+ar.normalized(a.get('label',''))
        rows.append(([k],a))
    return _dedupe(rows)

def _cves(p):
    return _dedupe([([_s(c.get('value')).upper()],c) for c in _list(p.get('cves')) if c.get('value')])

def _iocs(p):
    return _dedupe([([_s(i.get('value'))],i) for i in _list(p.get('iocs')) if i.get('value')])

def _judgments(p):
    return _dedupe([([ar.normalized(j.get('text',''))],j) for j in _list(p.get('ai')) if ar.normalized(j.get('text',''))])

def _strength(e):return STRENGTH.get(e.get('confidence'),-1)
def _order(items,entries):
    """High → Moderate → Low → Catalog, then label, so quoted findings lead."""
    return [i for _,i in sorted(zip(entries,items),key=lambda x:(-_strength(x[0]),x[1]['label'].casefold()))]

def _cap(items,change=False):
    if len(items)<=CAP:return items
    more=dict(label='+'+str(len(items)-CAP)+' more',detail=str(len(items)),ref='')
    if change:more.update({'from':'','to':''})
    return items[:CAP]+[more]

def _plural(n,word,many=None):return f'{n} {word if n==1 else many or word+"s"}'

def diff(old,new):
    old=_dict(old);new=_dict(new)
    out=dict(subject=_s(new.get('name') or old.get('name')),**{'from':_ends(old),'to':_ends(new)},summary='',total=0,sections=[])
    counts={}
    def section(key,added,removed,changed):
        counts[key]=(len(added),len(removed),len(changed))
        out['sections'].append(dict(key=key,label=dict(SECTIONS)[key],added=_cap(added),removed=_cap(removed),changed=_cap(changed,True)))
    a,r,_=_match(_reports(old),_reports(new))
    section('reports',[_report_item(d) for d in a],[_report_item(d) for d in r],[])
    a,r,_=_match(_names(old),_names(new))
    section('names',[_item(*v) for v in a],[_item(*v) for v in r],[])
    stronger=weaker=0
    # 2.5.2 moved products of the victim from tools to platforms. A move between these lists is shown once, where it now is.
    SOFTWARE=('tools','malware','platforms')
    keyed={f:{k:f for keys,_ in _entries(new,f) for k in keys} for f in SOFTWARE}
    def moved(field,e,side):
        rows=_entries({'intel':{field:[e]}},field)
        keys=rows[0][0] if rows else []
        return next((f for f in SOFTWARE if f!=field and any(k in side[f] for k in keys)),None)
    was={f:{k:f for keys,_ in _entries(old,f) for k in keys} for f in SOFTWARE}
    for field in INTEL:
        a,r,pairs=_match(_entries(old,field),_entries(new,field))
        if field in SOFTWARE:
            r=[e for e in r if not moved(field,e,keyed)]
            notes={id(e):dict(SECTIONS)[moved(field,e,was)] for e in a if moved(field,e,was)}
        changed=[]
        for x,y in pairs:
            if x.get('confidence')!=y.get('confidence'):
                if _strength(y)>_strength(x):stronger+=1
                else:weaker+=1
                changed.append(dict(label=_entry_label(field,y),**{'from':_s(x.get('confidence'))},to=_s(y.get('confidence')),
                                    detail=('now '+_s(y.get('basis'))) if y.get('basis') else ''))
        items=[_entry_item(field,e) for e in a]
        if field in SOFTWARE:
            for e,i in zip(a,items):
                if id(e) in notes:i['detail']+=' · was listed under '+notes[id(e)]
        section(field,_order(items,a),_order([_entry_item(field,e) for e in r],r),changed)
    a,r,_=_match(_activity(old),_activity(new))
    def act(x):return _item(' · '.join(v for v in (_s(x.get('date')),_s(x.get('label'))) if v),_plural(len(x.get('docs') or []),'report') if x.get('docs') else '',(x.get('docs') or [''])[0])
    section('activity',[act(x) for x in sorted(a,key=lambda x:str(x.get('date') or ''),reverse=True)],[act(x) for x in r],[])
    a,r,pairs=_match(_cves(old),_cves(new))
    kev_gained=[sum(1 for x,y in pairs if y.get('kev') and not x.get('kev'))]
    def kev(c):return 'Known exploited (CISA KEV)' if c.get('kev') else 'Not in KEV'
    def cve(c):
        k=_dict(c.get('kev'))
        return _item(_s(c.get('value')).upper()+(' · '+_s(k.get('vulnerabilityName')) if k.get('vulnerabilityName') else ''),kev(c),(c.get('docs') or [''])[0])
    section('cves',[cve(c) for c in a],[cve(c) for c in r],
            [dict(label=_s(y.get('value')).upper(),**{'from':kev(x)},to=kev(y),detail='') for x,y in pairs if bool(x.get('kev'))!=bool(y.get('kev'))])
    a,r,pairs=_match(_iocs(old),_iocs(new))
    def ioc(i):
        n=i.get('publishers')
        detail=_s(i.get('status') or 'Pending')+(' · '+_plural(n,'publisher') if isinstance(n,int) else '')
        return _item(_s(i.get('kind'))+' · '+_s(i.get('value')),detail,(i.get('sources') or [''])[0])
    section('indicators',[ioc(i) for i in a],[ioc(i) for i in r],
            [dict(label=_s(y.get('kind'))+' · '+_s(y.get('value')),**{'from':_s(x.get('status') or 'Pending')},to=_s(y.get('status') or 'Pending'),detail='')
             for x,y in pairs if (x.get('status') or 'Pending')!=(y.get('status') or 'Pending')])
    a,r,_=_match(_judgments(old),_judgments(new))
    def judge(j):return _item(j.get('text'),'',j.get('doc'))
    section('judgments',[judge(j) for j in a],[judge(j) for j in r],[])
    out['total']=sum(sum(v) for v in counts.values())
    if not out['total']:return out
    added={k:v[0] for k,v in counts.items()}
    kev_now=kev_gained[0]
    clauses=[(added['reports'],_plural(added['reports'],'new report')),
             (added['techniques'],_plural(added['techniques'],'new technique')),
             (stronger,f'{stronger} stronger'),(weaker,f'{weaker} weaker'),
             (added['tools'],_plural(added['tools'],'new tool')),
             (added['malware'],f"{added['malware']} new malware"),
             (added['cves'],_plural(added['cves'],'new CVE')),
             (added['indicators'],_plural(added['indicators'],'new indicator')),
             (added['activity'],_plural(added['activity'],'new activity entry','new activity entries')),
             (added['platforms'],_plural(added['platforms'],'new platform')),
             (added['names'],_plural(added['names'],'new name')),
             (added['sectors'],_plural(added['sectors'],'new sector')),
             (added['countries'],_plural(added['countries'],'new country','new countries')),
             (added['judgments'],_plural(added['judgments'],'new judgment')),
             (kev_now,f'{kev_now} now in KEV'),
             (counts['indicators'][2],_plural(counts['indicators'][2],'review change')),
             (sum(v[1] for v in counts.values()),f'{sum(v[1] for v in counts.values())} removed')]
    out['summary']=' · '.join([text for n,text in clauses if n][:5])
    return out

def empty(subject='',to=None):
    """The shape of a diff with no earlier record."""
    return dict(subject=subject,**{'from':None,'to':to},summary='',total=0,
                sections=[dict(key=k,label=l,added=[],removed=[],changed=[]) for k,l in SECTIONS])

# ---- History helpers (database reads; not used by diff) ----

def previous(subject,exclude=None):
    """(id, payload) of the most recent Saved History record for this subject, or None."""
    import logbook
    key=ar.normalized(subject)
    with ar.connect() as db:
        rows=db.execute("SELECT id,name FROM investigations WHERE status='Saved' AND payload IS NOT NULL ORDER BY finished DESC,id DESC").fetchall()
        for r in rows:
            if r['id']!=exclude and ar.normalized(r['name'])==key:
                blob=db.execute('SELECT payload FROM investigations WHERE id=?',(r['id'],)).fetchone()[0]
                return r['id'],logbook.unpack(blob)
    return None

def since(prev_id,prev,frozen):
    d=diff(prev,frozen)
    return dict(id=prev_id,captured=_ends(prev)['captured'],summary=d['summary'],total=d['total'])
