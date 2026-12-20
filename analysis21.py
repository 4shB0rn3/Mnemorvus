"""Transparent checks on archived evidence. No network access or automatic approvals."""
import re
from collections import defaultdict
from datetime import datetime
from urllib.parse import urlsplit
from archive import indicator, normalized, clean, match, digest, connect
from catalog import GOV, NEWS

IOC_HEADING=re.compile(r'\bindicators? of compromise\b|\biocs?\b|\bsha[- ]?(?:256|1)\b|\bmd5\b|malicious (?:domains?|ips?|urls?)|^ip address\b',re.I)
SKIP=re.compile(r'\b(?:benign|legitimate|unrelated|example|inactive|victim|psexec|dual.use|clean file|references|bibliography)\b',re.I)
def text_iocs(t,published='',page=None):
    found={}
    budget=0
    for line in t.splitlines():
        line=clean(line,2500)
        if not line: continue
        if IOC_HEADING.search(line): budget=35
        if re.match(r'^(references|appendix|conclusion|mitigations|recommendations)\b',line,re.I):budget=0
        if not budget: continue
        budget-=1
        if SKIP.search(line): continue
        for raw in re.split(r'[\s,;|]+',line):
            raw=raw.strip('()<>"\'.,')
            if not ('.' in raw or len(raw) in (32,40,64) or ':' in raw): continue
            v=indicator(raw,line,published)
            if not v or re.search(r'\.(exe|dll|bat|pdf|docx?|js|txt|zip|json|rar|ps1|log|csv|png|jpg|vbs)$',v['value'],re.I):continue
            if v['kind'] in ('Domain','URL') and '[.]' not in raw and not raw.startswith('hxxp') and len(line.split())>4:continue
            if page:v['page']=page
            found.setdefault(v['value'],v)
            if len(found)>=300:return list(found.values())
    return list(found.values())

def role(d):
    c=d['category']
    if d.get('unreviewed'):return 'New publisher','Review identity and original evidence. Excluded from automatic alias expansion and IOCs.'
    if d.get('local'):return 'Local document','Verify publisher and date manually'
    if c=='Claim':return 'Unverified claim','Tracker records a listing only'
    if c=='Pulse':return 'Community lead','Check the pulse author and original sources'
    if c=='Headline':return 'Headline only','Full text has not been imported'
    if c=='Feed':return 'Indicator feed','Check age and indicator role'
    if c in ('Profile','Directory'):return 'Reference catalog','Check naming scope and underlying references'
    if d['source'] in GOV:return 'Official publication','Authoritative for its stated scope'
    if d.get('origin') and not d['origin'].startswith(d['source']):return 'Secondary coverage','Depends on a named upstream report'
    if d.get('bundled'):return 'Curated note','Verify the dated summary against the publisher'
    if d['source'] in NEWS:return 'News analysis','Check sources and treatment of claims'
    return 'Publisher research','Check methodology and primary observations'

def urlkey(url):
    try:
        u=urlsplit(url)
        return (u.hostname or '').removeprefix('www.')+u.path.rstrip('/')+('?'+u.query if u.query and u.path=='/s2cMainServlet' else '')
    except ValueError:return ''

def origins(docs):
    # Group plausible dependencies conservatively. Do not represent groups as verified independence.
    parents={}
    def root(k):
        parents.setdefault(k,k)
        while k!=parents[k]:
            parents[k]=parents[parents[k]]
            k=parents[k]
        return k
    def link(a,b):parents[root(b)]=root(a)
    known={urlkey(d['url']):d['id'] for d in docs if d['category']=='Research' and not d.get('local')}
    cited={}
    for d in docs:
        k=d['id']
        d['role'],d['basis']=role(d)
        if d['category'] not in ('Research','Profile','Pulse'):continue
        if d.get('local'):continue
        link(k,'publisher:'+d['source'])
        if d.get('origin'):link(k,'origin:'+d['origin'])
        if len(d['summary'])>100:link(k,'summary:'+digest(normalized(d['summary'])))
        if d['category']=='Profile':continue
        for url in d.get('references',[]):
            key=urlkey(url)
            if key in known and known[key]!=k and d['category']!='Profile':
                d['basis']='Links to another archived report. Check for shared evidence.'
                # A report that cites another joins that report's group. The cited reports are not merged with each
                # other, because one article citing three independent sources used to collapse them into one group.
                if d['category']=='Pulse':link(k,known[key])
                else:cited.setdefault(k,known[key])
            elif key and len(key)>24 and d['category']=='Pulse':link(k,'ref:'+key)
    for d in docs:
        k=d['id'];seen={k}
        while k in cited and cited[k] not in seen:
            k=cited[k];seen.add(k)
        d['cluster']=root(k)

MONTHS='January February March April May June July August September October November December'.split()
MONTH='(?:'+'|'.join(MONTHS)+')'
DATE=re.compile(r'\b(?:20\d\d-\d\d-\d\d|'+MONTH+r' \d{1,2},? 20\d\d|\d{1,2} '+MONTH+r' 20\d\d)\b',re.I)
QUANTITY=re.compile(r'\b(\d{1,3}(?:,\d{3})+|\d{1,6})\s+((?:(?:named|alleged|verified|public|reported|victim|confirmed|anonymous|unique|claimed)\s+){0,3})(victims?|claims?|organizations?|incidents?|attacks?|breaches|listings?|posts?)\b',re.I)
RISK=re.compile(r'inflat(?:e|ed|ion)|double.count|duplicate (?:victim|claim|post)|recycl(?:ing|ed) (?:data|claims)|denied (?:a |the )?(?:breach|attack|claim)|disputed (?:the )?claim|overstat(?:ed|ement)|false claims?',re.I)

def activity_date(s):
    m=DATE.search(s)
    if not m:return ''
    for f in ('%Y-%m-%d','%B %d %Y','%d %B %Y'):
        try:return datetime.strptime(m[0].replace(',',''),f).date().isoformat()
        except ValueError:pass
    return ''

def checks(p):
    flags=[]; totals=[]; timeline=[]; cves=defaultdict(list); tracks=defaultdict(int)
    by_day=defaultdict(list); claims=defaultdict(list); comparable=defaultdict(list)
    aliases=[p['name'],*p['aliases']]
    positions=defaultdict(list)
    seen=set()
    def flag(label,text,ids):
        flags.append(dict(label=label,text=text,docs=list(dict.fromkeys(ids))))
    for d in p['docs']:
        uid=d['id']; c=d['category']; date=d['date']
        if c=='Claim':
            tracks[d['source']]+=1
            by_day[(date,d['source'])].append(uid)
            org=normalized(d['title'].partition(' · ')[2])
            if org and not re.search(r'\b(?:anonymous|undisclosed|unknown|unnamed|hidden|redacted)\b',org):
                claims[org].append(uid)
            continue
        if c not in ('Research','Profile','Headline'):continue
        if date:timeline.append(dict(date=date,label={'Profile':'Catalog update','Headline':'Headline'}.get(c,'Publication'),text=d['title'],docs=[uid]))
        if c=='Headline':continue
        for block in [d['summary'],*d.get('passages',[])]:
            for s in re.split(r'(?<=[.!?])\s+',block):
                if (uid,s) in seen or d.get('mention_only') and not match(s,aliases):continue
                seen.add((uid,s))
                for value in re.findall(r'\bCVE-20\d\d-\d{4,8}\b',s.upper()):
                    # A report cannot discuss a CVE numbered after its own publication year. Such a match is page furniture.
                    if date[:4].isdigit() and int(value[4:8])>int(date[:4]):continue
                    if uid not in cves[value]:cves[value].append(uid)
                if not d.get('mention_only') and re.search(r'\bencrypt(?:s|ed|ion|ing)?\b',s,re.I):
                    if re.search(r'\b(?:does not|did not|never|doesn.t|didn.t) (?:use (?:file )?)?encrypt(?:ion)?\b|\bno encryption was (?:used|observed)',s,re.I):
                        positions['negative'].append(uid)
                    elif re.search(r'\b(?:encrypts|encrypted) (?:the |victim )?(?:systems|files|data|servers)|\buses (?:file )?encryption',s,re.I):
                        positions['positive'].append(uid)
                if RISK.search(s):flag('Claim quality',clean(s,380),[uid])
                if re.search(r'\b(?:attacked|observed|began|claimed|published|posted|targeted|disclosed|tracked|detected|compromised|reported|identified|launched|leaked|disrupted)\b',s,re.I):
                    when=activity_date(s)
                    if when:timeline.append(dict(date=when,label='Reported activity',text=clean(s,360),docs=[uid]))
                for m in QUANTITY.finditer(s):
                    n=int(m[1].replace(',',''))
                    period=re.search(r'\b'+MONTH+r' 20\d\d\b',s,re.I)
                    scope=clean(m[2]+m[3]).lower()
                    window=activity_date(s) or (period[0].title() if period else '')
                    row=dict(count=n,scope=scope,period=window,doc=uid,text=clean(s,360))
                    totals.append(row)
                    if window and not re.search(r'at least|more than|up to|over \d|nearly|approximately',s,re.I):
                        comparable[window,scope].append(row)
    if positions['positive'] and positions['negative'] and len(set(positions['positive']+positions['negative']))>1:
        flag('Different encryption accounts','Sources describe both encryption and its absence. Check incident dates and scope before generalizing across the actor.',positions['positive']+positions['negative'])
    for (date,source),ids in by_day.items():
        if date:timeline.append(dict(date=date,label='Tracker observation',text=f'{source} recorded {len(ids)} unverified listing(s).',docs=ids))
    repeats=[v for v in claims.values() if len(v)>1]
    if repeats:
        flag('Possible duplicates',f'{len(repeats)} normalized names recur across tracker records. Check for reposts, separate incidents and naming collisions.',[i for ids in repeats for i in ids])
    for (period,scope),items in comparable.items():
        counts=sorted({i['count'] for i in items})
        if len(counts)>1 and len({i['doc'] for i in items})>1:
            flag('Conflicting totals',f'{period} · {scope} · '+', '.join(map(str,counts))+'. Check cutoffs, geography and inclusion rules.',[i['doc'] for i in items])
    research=[d for d in p['docs'] if d['category']=='Research' and not d.get('local') and not d.get('mention_only') and not d.get('unreviewed')]
    counts=dict(publishers=len({d['source'] for d in research}),groups=len({d['cluster'] for d in research}),
                repeated=len(repeats),trackers=dict(tracks),overlap=sum(i['publishers']>1 for i in p['iocs']))
    with connect() as db:
        row=db.execute("SELECT v FROM state WHERE k='kev'").fetchone()
    import json
    kev=json.loads(row[0]) if row else {}
    p.update(checks=flags,counts=counts,totals=totals,timeline=sorted(timeline,key=lambda x:x['date'],reverse=True),
             kev_date=kev.get('checked',''),cves=[dict(value=v,docs=ids,kev=kev.get('entries',{}).get(v)) for v,ids in cves.items()])
    return p
