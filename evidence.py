"""Cited name links, passage selection and transparent profile coverage."""
from collections import defaultdict
import re
import catalog
from archive import clean, match, normalized

# Require an explicit naming phrase. Co-occurrence alone is not identity evidence.
WORD=r"(?:[A-Z][a-zA-Z0-9-]{1,26}|[A-Z]{2,8} ?[0-9]{3,6})"
NAME=WORD+r"(?: "+WORD+r"){0,3}"
LINK=re.compile(r"(?<!\w)("+NAME+r")(?: \([A-Z0-9-]{2,12}\))?,?\s+(?i:(?:is |was )?(?:also )?(?:known|tracked|referred to) as|aka|a\.k\.a\.)\s+("+NAME+r"(?:(?:,\s*(?:and )?| and | or )"+NAME+r"){0,5})")
STOP={'a','the','it','its','this','group','hackers','researchers','attackers','ransomware','threat actor','threat group','unknown','none','malware','actors','microsoft','cisa','fbi','mitre','security','russia','china','they'}
def clean_name(name):
    name=re.sub(r'^(?:(?:The|A|An|Our|This|Targeting|Researchers|By) )+','',name).strip()
    if re.fullmatch(r'[A-Za-z][\w-]*(?: [\w-]+){0,3}',name) and 4<=len(name)<=48 and normalized(name) not in STOP:
        return name
    return ''

def naming(d):
    if d.get('local') or d.get('unreviewed') or d['category']!='Research' or not d.get('full'):return []
    groups=[]
    for block in [d['summary'],*d.get('passages',[])[:45]]:
        block=re.sub(r'["“”‘’]', '', block)
        for hit in LINK.finditer(block):
            names=[clean_name(n) for n in [hit[1],*re.split(r',\s*(?:and )?| and | or ',hit[2])]]
            names=list(dict.fromkeys(n for n in names if n))
            if len(names)>1 and hit[0] not in [g['text'] for g in groups]:
                groups.append(dict(names=names,text=hit[0]))
            if len(groups)>=8:return groups
    return groups

def spellings(q):
    alts=[q]
    if re.fullmatch(r'[A-Za-z0-9]{3,18} [A-Za-z0-9]{3,18}',q):
        alts.append(q.replace(' ',''))
    if re.fullmatch(r'[A-Z][a-z]{2,15}[A-Z][a-z]{2,15}',q):
        alts.append(re.sub(r'(?<=[a-z])(?=[A-Z])',' ',q))
    return alts

def linked(base,docs):
    variants=list(dict.fromkeys([*base,*spellings(base[0])]))
    leads={}
    for d in docs:
        for g in d.get('name_links',[]):
            if not any(normalized(n) in {normalized(a) for a in variants} for n in g['names']):continue
            for n in g['names']:
                if normalized(n) in {normalized(a) for a in variants}:continue
                entry=leads.setdefault(normalized(n),dict(name=n,docs=[],sources=[],text=g['text']))
                if d['id'] not in entry['docs']:
                    entry['docs'].append(d['id'])
                    entry['sources'].append(d['source'])
    for rec in leads.values():
        # Only official, explicitly stated name links widen matching automatically.
        rec['expand']=any(s in catalog.GOV for s in rec['sources'])
        if rec['expand']:variants.append(rec['name'])
    return list(dict.fromkeys(variants)),list(leads.values())[:12]

# Navigation and promotional text that older archives stored as article passages.
MONTH_ABBR=r'(?:January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)\.?'
DATES=re.compile(r'(?<![\w/])(?:'+MONTH_ABBR+r' \d{1,2},? 20\d\d|\d{1,2} '+MONTH_ABBR+r',? 20\d\d|\d{1,2}/\d{1,2}/(?:20)?\d\d|20\d\d-\d\d-\d\d)(?![\w/])')
BREAK=re.compile(r'\.\s+[A-Z]')
PROMO=re.compile(r'(?:Sign up|Subscribe|Check out this upcoming webinar|Learn more about how|Register now|Read more:|Share this)(?!\w)')
# Related-post cards: "December 14 19 min read Agentic offensive framework ..."
TEASER=re.compile(r'(?:January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)\.? \d{1,2}(?:,? 20\d\d)? \d{1,3} min read(?!\w)')
def headlines(s):
    """A run of dated headlines: two or more dates, no sentence break and no lowercase clause of four words."""
    if BREAK.search(s) or len(DATES.findall(s))<2:return False
    run=0
    for w in s.split():
        if w[0].islower():
            run+=1
            if run>=4:return False
        elif w[0].isalpha():run=0
    return True

def boilerplate(hits,names):
    """Drop sidebar, related-post and call-to-action passages. Never empties a document. PDFs have no sidebars."""
    docs=[d for d in hits if d['category']=='Research' and not d.get('local') and d.get('passages')]
    repeated=set()
    by=defaultdict(list)
    for d in docs:by[d['source']].append(d)
    for source,group in by.items():
        if len(group)<2:continue
        index=defaultdict(set)
        for i,d in enumerate(group):
            for s in set(d['passages']):index[s].add(i)
        shared={s:ix for s,ix in index.items() if len(ix)>1}
        if not shared:continue
        # Copies of one article (same title, or mostly the same passages) count as one document.
        pairs=defaultdict(int)
        # Copies share their own text, which few documents contain. Lines on many pages need no pair count.
        for ix in shared.values():
            if len(ix)>8:continue
            ix=sorted(ix)
            for a in range(len(ix)):
                for b in ix[a+1:]:pairs[ix[a],b]+=1
        parent=list(range(len(group)))
        def root(i):
            while parent[i]!=i:parent[i]=parent[parent[i]];i=parent[i]
            return i
        titles=[normalized(d['title']) for d in group];sizes=[len(set(d['passages'])) for d in group]
        for (a,b),n in pairs.items():
            if titles[a]==titles[b] or n>=0.6*min(sizes[a],sizes[b]):parent[root(b)]=root(a)
        for s,ix in shared.items():
            # A long statement about the subject repeated in two reports is evidence, not navigation.
            if len({root(i) for i in ix})>1 and not (len(s)>=200 and match(s,names)):repeated.add((source,s))
    for d in docs:
        drop={i for i,s in enumerate(d['passages']) if (d['source'],s) in repeated or not d.get('page_map') and headlines(s) or len(s)<=300 and PROMO.match(s) or len(s)<=700 and TEASER.match(s)}
        if not drop or len(drop)==len(d['passages']):continue
        first=clean(' '.join(d['passages'][:5]),2000)
        for k in ('passages','sections','page_map'):
            if isinstance(d.get(k),list):d[k]=[x for i,x in enumerate(d[k]) if i not in drop]
        # A summary built from the first passages repeats the sidebar. Rebuild only that kind.
        if d['summary']==first:d['summary']=clean(' '.join(d['passages'][:5]),2000)
    return hits

# PDF page furniture: the header or footer printed on every page ("FBI | CISA TLP:CLEAR Page 2 of 14 | Product ID:
# AA23-320A TLP:CLEAR"). Text extraction glues it to the first sentence of each page.
TLP=r'TLP:(?:CLEAR|WHITE|GREEN|AMBER(?:\+STRICT)?|RED)'
PAGE=re.compile(r'(?<!\S)Page \d+ of \d+(?!\S)')
PRODUCT=re.compile(r'(?<!\S)\|\s*Product ID:\s*[A-Z0-9][A-Z0-9-]*(?!\S)')
MARKER=re.compile(r'(?<!\S)'+TLP+r'(?!\S)')
# Tokens a running header is made of: TLP markers, separators, agency acronyms (ASD’s), product ids, icon glyphs.
HEADERISH=re.compile(r'(?:'+TLP+r'|\||Product|ID:|[A-Z0-9][A-Z0-9&.\-]*(?:[’\']s)?|[-]+)')
CONTEXT=20

def _shape(tokens):
    return tuple(re.sub(r'\d+','0',t) for t in tokens)

def _run(tokens):
    return r'(?<!\S)'+r'\s+'.join(r'\d+'.join(map(re.escape,re.split(r'\d+',t))) for t in tokens)+r'(?!\S)'

def _standalone(s):
    # A TLP marker in a sentence ("distributed as TLP:CLEAR.") is text. One after a lowercase word stays.
    def drop(m):
        before=s[:m.start()].rstrip()
        return m[0] if before and before[-1].islower() else ' '
    s=PRODUCT.sub(' ',PAGE.sub(' ',s))
    s=MARKER.sub(drop,s)
    return ' '.join(s.split())

def pdf_furniture(passages):
    """Remove the page header/footer of ONE PDF document. Returns one string per passage, in order; '' where a passage
    held nothing but furniture. The header and footer runs are learned from this document: header-like words next to
    a `Page N of M` marker that repeat (digits ignored) on three or more passages."""
    left=defaultdict(set);right=defaultdict(set);seen=[]
    for i,s in enumerate(passages):
        for m in PAGE.finditer(s):
            before=s[:m.start()].split()[-CONTEXT:];after=s[m.end():].split()[:CONTEXT]
            k=len(before)
            while k and HEADERISH.fullmatch(before[k-1]):k-=1
            before=before[k:]
            k=0
            while k<len(after) and HEADERISH.fullmatch(after[k]):k+=1
            after=after[:k]
            seen.append((before,after))
            for n in range(1,len(before)+1):left[_shape(before[-n:])].add(i)
            for n in range(1,len(after)+1):right[_shape(after[:n])].add(i)
    heads=set();tails=set()
    for before,after in seen:
        n=max((n for n in range(1,len(before)+1) if len(left[_shape(before[-n:])])>=3),default=0)
        if n:heads.add(tuple(before[-n:]))
        n=max((n for n in range(1,len(after)+1) if len(right[_shape(after[:n])])>=3),default=0)
        if n:tails.add(tuple(after[:n]))
    def either(runs):return '|'.join(_run(r) for r in sorted(runs,key=len,reverse=True))
    around=re.compile((r'(?:(?:'+either(heads)+r')\s*)?' if heads else '')+PAGE.pattern+(r'(?:\s*(?:'+either(tails)+r'))?' if tails else ''))
    # A learned run that carries a TLP marker also goes where a page prints it away from the page marker.
    loose=[re.compile(_run(r)) for r in sorted(heads|tails,key=len,reverse=True) if any(MARKER.fullmatch(t) for t in r)]
    out=[]
    for s in passages:
        if not (PAGE.search(s) or MARKER.search(s) or PRODUCT.search(s)):
            out.append(s);continue
        t=around.sub(' ',s)
        for p in loose:t=p.sub(' ',t)
        t=_standalone(t)
        out.append(t if t!=' '.join(s.split()) else s)
    return out

def is_pdf(d):
    return d['url'].lower().endswith('.pdf') or bool(d.get('local')) or bool(d.get('page_map'))

def pdf_clean(d):
    """Apply `pdf_furniture` to one stored document. `sections` and `page_map` stay aligned. Never empties it."""
    passages=d.get('passages')
    if not passages:return d
    cleaned=pdf_furniture(passages)
    if cleaned==passages:return d
    keep=[i for i,t in enumerate(cleaned) if t]
    if not keep:return d
    for k in ('sections','page_map'):
        if isinstance(d.get(k),list) and len(d[k])==len(passages):d[k]=[d[k][i] for i in keep]
    if d.get('summary') in passages:d['summary']=cleaned[passages.index(d['summary'])] or d['summary']
    elif d.get('summary'):
        # A summary is the opening passages, cut to length. Clean it the same way.
        s=pdf_furniture(passages+[d['summary']])[-1]
        if s:d['summary']=s
    d['passages']=[cleaned[i] for i in keep]
    return d

def furniture(hits):
    """Profile time: clean PDF documents already stored with their page furniture."""
    for d in hits:
        if is_pdf(d):pdf_clean(d)
    return hits

def pdf_quote(quote,found):
    """A stored quote copied before page furniture was removed. Returns the quote without the furniture when
    `found(cleaned)` accepts it, else ''. Only header-like words next to a furniture marker may go."""
    if not isinstance(quote,str):return ''
    words=quote.split()
    core=[False]*len(words);i=0
    while i<len(words):
        if i+3<len(words) and PAGE.fullmatch(' '.join(words[i:i+4])):
            core[i:i+4]=[True]*4;i+=4;continue
        if MARKER.fullmatch(words[i]):core[i]=True
        elif words[i]=='|' and i+3<len(words) and PRODUCT.fullmatch(' '.join(words[i:i+4])):
            core[i:i+4]=[True]*4;i+=4;continue
        i+=1
    if not any(core):return ''
    # Windows of header-like words that hold furniture. In each, try removing a span that covers its markers.
    windows=[];i=0
    while i<len(words):
        if core[i] or HEADERISH.fullmatch(words[i]):
            j=i
            while j<len(words) and (core[j] or HEADERISH.fullmatch(words[j])):j+=1
            if any(core[i:j]):windows.append((i,j))
            i=j
        else:i+=1
    options=[]
    for a,b in windows:
        first=next(k for k in range(a,b) if core[k]);last=max(k for k in range(a,b) if core[k])
        spans=[(x,y) for x in range(a,first+1) for y in range(last+1,b+1)]
        options.append(sorted(spans,key=lambda p:p[1]-p[0])+[None])
    combos=[[]]
    for opts in options:
        combos=[c+[o] for c in combos for o in opts][:5000]
    combos.sort(key=lambda c:sum(y-x for x,y in (o for o in c if o)))
    for c in combos:
        drop=set()
        for o in c:
            if o:drop|=set(range(*o))
        if not drop:continue
        q=' '.join(w for k,w in enumerate(words) if k not in drop)
        if len(q)>=20 and found(q):return q
    return ''

def scope(d,names):
    if d['category']!='Research':return
    dedicated=bool(d.get('subject')) or match(d['title'],names)
    passages=d.get('passages') or [d['summary']]
    headings=d.get('sections',[])
    selected=[]
    for i,t in enumerate(passages):
        heading=headings[i] if i<len(headings) else ''
        if match(t,names) or match(heading,names):
            selected.append((i,t,heading))
    if not dedicated:
        # Keep only the passages on this subject. Never copy article-wide IOC tables from a roundup.
        d['iocs']=[];d['relations']=[]
        section=any(match(h,names) for _,_,h in selected)
        direct=any(any(match(n,names) for n in g['names']) for g in d.get('name_links',[]))
        if not (section or direct or len({t for _,t,_ in selected})>=2):
            d['mention_only']=True
        else:d['section_only']=True
        if selected:
            d['passages']=[t for _,t,_ in selected]
            d['sections']=[h for _,_,h in selected]
            if d.get('page_map'):d['page_map']=[d['page_map'][i] for i,_,_ in selected]
            d['summary']=clean(' '.join(d['passages'][:3]),1500)
    elif selected and not d.get('bundled') and not d.get('starter'):
        d['summary']=clean(' '.join(t for _,t,_ in selected[:3]),1500)
    if d.get('unreviewed'):
        d['iocs']=[]
    if d.get('mention_only') or d.get('local') or d.get('unreviewed') or not d.get('full'):return
    # Labels are evidence topics, not inferred ownership or ATT&CK mappings.
    text=' '.join([d['summary'],*[t for _,t,_ in selected[:6]]])
    for label,pattern in TOPICS.items():
        if re.search(pattern,text,re.I):
            pair=['Reported topic',label]
            if pair not in d.setdefault('relations',[]):d['relations'].append(pair)

TOPICS={'Extortion':r'\bextort(?:ion|s|ed)?\b','Social engineering':r'\bsocial engineering\b',
        'Phishing':r'\b(?:callback |spear)?phishing\b','Data theft':r'\b(?:data theft|exfiltrat(?:ion|ed|e)|stolen data)\b',
        'Ransomware':r'\bransomware\b','Impersonation':r'\bimpersonat(?:e|ing|ion|ed)\b'}
def tier(d):
    if d.get('local'):return 'Local document'
    if d.get('unreviewed'):return 'New publisher · review'
    if d['category']=='Profile':return 'Reference catalog'
    if d['category']!='Research':return d['category']
    if d['source'] in catalog.GOV:return 'Authoritative'
    if d['source'] in catalog.NEWS:return 'Independent reporting'
    return 'Established research'

def enrich(p,leads):
    docs=p['docs'];ids={d['id'] for d in docs}
    for d in docs:d['tier']=tier(d)
    for r in leads:
        r['docs']=[uid for uid in r['docs'] if uid in ids]
    leads=[r for r in leads if r['docs']]
    for r in leads:
        p['edges'].append(dict(kind='Reported alias' if r['expand'] else 'Name lead',label=r['name'],doc=r['docs'][0]))
    research=[d for d in docs if d['category']=='Research' and not d.get('mention_only') and not d.get('local')]
    primary=[d for d in research if not d.get('unreviewed')]
    trusted={d['cluster'] for d in primary}
    if p['official']:state='Established actor · ATT&CK'
    elif not docs:state='No local evidence'
    elif primary:state='Research profile' if len(trusted)>1 else 'Preliminary profile'
    else:state='Unverified topic'
    p['profile_status']=state
    p['name_links']=leads
    p['coverage']={
        'Public research':len(research),
        'Official advisories':sum(d['source'] in catalog.GOV for d in primary),
        'Reported names':len(leads)+len(p['aliases']),
        'Dated activity':sum(t['label']=='Reported activity' for t in p['timeline']),
        'Indicators':len([i for i in p['iocs'] if i['status']!='Rejected']),
        'Source groups':len(trusted)}
    p['gaps']=[k for k,v in p['coverage'].items() if not v]
    return p
