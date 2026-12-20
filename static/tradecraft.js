// Tradecraft (v2.5): facts extracted from cited public reporting, plus the report sections built from them.
// Labels describe source support only. Missing intel (v2.4 snapshots) reads as status "none" with empty lists.
const TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Defense Evasion','Stealth','Defense Impairment','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact']
// ATT&CK renames and adds tactics between releases. Any name not listed above keeps its own column after the known ones.
function tacticOrder(t){return [...TACTICS,...[...new Set(t.techniques.flatMap(e=>e.tactics))].filter(n=>!TACTICS.includes(n)).sort()]}
const LEVELS=['High','Moderate','Low','Catalog']
const KINDS={techniques:'Technique',tools:'Tool',malware:'Malware',platforms:'Platform',sectors:'Sector',countries:'Country',motivations:'Motivation',activity:'Extracted activity'}
function intelOf(p){
 const i=p&&p.intel&&typeof p.intel==='object'?p.intel:{}
 const known=new Set((p?.docs||[]).map(d=>d.id))
 const arr=x=>Array.isArray(x)?x:[]
 const list=k=>arr(i[k]).filter(e=>e&&typeof e==='object').map(e=>({...e,label:String(e.label??''),id:String(e.id??''),basis:String(e.basis??''),
   docs:arr(e.docs).filter(id=>known.has(id)),tactics:arr(e.tactics).map(String),
   aliases:[...new Set(arr(e.aliases).filter(a=>a!=null&&String(a).trim()).map(String))].filter(a=>a!==String(e.label??'')),support:arr(e.support).filter(x=>x&&typeof x==='object'&&x.quote)}))
 const out={status:['partial','ready'].includes(i.status)?i.status:'none',extracted:+i.extracted||0,eligible:+i.eligible||0,catalog:!!i.catalog}
 for(const k of Object.keys(KINDS))out[k]=list(k)
 return out
}
const conf=c=>LEVELS.includes(c)?`<span class="cf ${c}" title="Source support · ${c}">${c}</span>`:''
function techUrl(id){
 const m=/^T(\d{4})(?:\.(\d{3}))?$/.exec(id||'')
 return m?`https://attack.mitre.org/techniques/T${m[1]}/${m[2]?m[2]+'/':''}`:''
}
const unmapped=e=>!e.tactics.length
// Other spellings merged into one tool, malware or platform entry. Nothing is shown when there are none.
const aka=e=>e.aliases?.length?` <small class="aka">also written ${esc(e.aliases.join(', '))}</small>`:''
const catalogOnly=e=>e.confidence==='Catalog'&&!e.support.length
function extractionText(x){
 if(x==null||x==='')return ''
 if(typeof x!=='object')return String(x)
 return Object.entries(x).map(([k,v])=>k+' '+(v&&typeof v==='object'?JSON.stringify(v):v)).join(' · ')
}
// Extraction runs as a background job (v2.5.2). While it runs for this subject the button is replaced by a disabled one.
function extractStatus(p,t){
 const live=!archiveView&&O&&O.ai
 const run=!archiveView&&extracting&&sameSubject(extracting.subject,p)
 const done=!archiveView&&!run&&extractDone&&sameSubject(extractDone.subject,p)?extractDone:null
 const rule=' Only items backed by a literal quote from a stored report are kept.'
 const button=(label,c='')=>run?'<button class="'+c+'" disabled>Extracting…</button>':live?act('extract',label,p.name,c):''
 const bar=run?`<div class="xrun" role="status" aria-live="polite"><div class="between"><span><b>${esc(extracting.stage||'Kimi · extracting tradecraft')}</b><br><small>You can keep browsing. The profile reloads when the job ends.</small></span>${t.status==='ready'?button(''):''}</div><div class="indet" aria-hidden="true"><i></i></div></div>`:''
 const outcome=done?`<div class="notice ${done.error?'caution':''} xdone" role="status"><div class="between"><span>${tag(done.error?'Extraction failed':'Extraction finished',done.error?'warn':'ok')} ${esc(done.summary)}</span>${done.history_id!=null?act('record','Saved as investigation #'+done.history_id+' →',done.history_id,'link'):''}</div></div>`:''
 let base
 if(t.status==='none')base=`<div class="notice between"><span>No tradecraft extracted yet. Run Standard or Deep with Include Kimi, or use Extract now.</span>${button('Extract now','primary')}</div>`
 else if(t.status==='partial')base=`<div class="notice between"><span>Extracted from ${t.extracted} of ${quantity(t.eligible,'eligible report')}.${rule}</span>${button('Extract remaining')}</div>`
 else base=`<p class="muted">Extracted from ${quantity(t.extracted,'report')}.${rule}</p>`
 return `<div id="xbar">${bar}${outcome}${base}</div>`
}
function pills(kind,list,print){
 return list.map((e,i)=>print?`<span class="pill">${esc(e.label)} ${conf(e.confidence)}</span>`:`<button class="pill" data-act="intel" data-v="${kind}|${i}">${esc(e.label)} ${conf(e.confidence)}</button>`).join(' ')
}
function actorCard(p,print=false){
 // Catalog aliases plus names an official source states outright.
 const t=intelOf(p),aliases=[...new Set([...(p.aliases||[]),...(p.name_links||[]).filter(l=>l&&l.expand&&l.name).map(l=>String(l.name))])].filter(n=>n!==p.name)
 const dated=(p.timeline||[]).filter(e=>e&&e.date&&['Reported activity','Extracted activity'].includes(e.label)).sort((a,b)=>a.date<b.date?-1:a.date>b.date?1:0)
 // Prefer the latest extracted activity for the last row when it is in the same month as, or later than, the latest reported activity.
 const latest=l=>dated.filter(e=>e.label===l).pop(),rep=latest('Reported activity'),ext=latest('Extracted activity')
 const first=dated[0],last=ext&&(!rep||String(ext.date).slice(0,7)>=String(rep.date).slice(0,7))?ext:dated[dated.length-1]
 if(print&&!aliases.length&&!dated.length&&!t.motivations.length&&!t.sectors.length&&!t.countries.length&&!p.name_links?.length)return ''
 const row=(k,v)=>v?`<div class="kv"><small>${k}</small><div>${v}</div></div>`:''
 const seen=e=>`${esc(date(e.date))} ${tag(e.label,e.label==='Extracted activity'?'xa':'ok')} ${refs(p,e.docs||[],print)}`
 const card=`<div class="actor">${row('Names',[p.name,...aliases].map(n=>tag(n)).join(' '))}
 ${row('Profile status',esc(p.official?'ATT&CK group · '+p.external:(p.profile_status||'Research topic')))}
 ${row('Motivations',pills('motivations',t.motivations,print))}
 ${first&&last!==first?row('First dated activity',seen(first))+row('Last dated activity',seen(last)):row('Dated activity',first?seen(first):'<span class="muted">No dated activity held</span>')}
 ${row('Sectors',pills('sectors',t.sectors,print))}
 ${row('Countries',pills('countries',t.countries,print))}</div>`
 return card+(print?namesView(p,true):'')
}
function techMatrix(t){
 const indexed=t.techniques.map((e,i)=>[e,i])
 const cols=tacticOrder(t).map(n=>[n,indexed.filter(([e])=>e.tactics.includes(n))]).filter(c=>c[1].length)
 const rest=indexed.filter(([e])=>unmapped(e))
 if(rest.length)cols.push(['Unmapped',rest])
 return `<div class="matrix">${cols.map(([n,items])=>`<div class="tactic"><div class="tname">${esc(n)} · ${items.length}</div>${items.map(([e,i])=>`<button class="tech" data-act="intel" data-v="techniques|${i}"><span><b>${esc(e.id||'—')}</b> · ${esc(e.label)}</span>${conf(e.confidence)}</button>`).join('')}</div>`).join('')}</div>`
}
function entryList(kind,list){
 return list.map((e,i)=>`<div class="item between"><span class="entry"><button class="link" data-act="intel" data-v="${kind}|${i}">${esc(e.label)}</button>${aka(e)}</span><span class="nowrap">${conf(e.confidence)} <small>${catalogOnly(e)?'ATT&amp;CK':quantity(e.docs.length,'report')}</small></span></div>`).join('')
}
const KIT=[['tools','Tools'],['malware','Malware'],['platforms','Platforms targeted or abused']]
function kitView(t){
 const shown=KIT.filter(([k])=>t[k].length)
 if(!shown.length)return '<p class="muted quiet">No tools, malware or platforms extracted.</p>'
 return `<div class="kit">${shown.map(([k,h])=>`<div class="panel"><div class="between"><h2>${h}</h2><small>${t[k].length}</small></div>${entryList(k,t[k])}</div>`).join('')}</div>`
}
function legendView(){
 return `<div class="legend">
 <div>${conf('High')} At least two separate source groups quote it, and one of them is an authoritative or established research publisher.</div>
 <div>${conf('Moderate')} One authoritative or established research source group quotes it, or two or more groups of other reporting do.</div>
 <div>${conf('Low')} Only weaker support, for example a single independent news article.</div>
 <div>${conf('Catalog')} Only the MITRE ATT&amp;CK catalog links it to this name. No collected report was quoted.</div>
 <small>Labels describe how well the collected sources support an item. They do not prove that it is true or attribute activity.</small></div>`
}
function tradecraftView(p){
 const t=intelOf(p)
 const layer=t.techniques.some(e=>techUrl(e.id))
 return `<div class="panel"><div class="between"><h2>Tradecraft</h2>${layer?act('navigator','ATT&CK Navigator layer ↓'):''}</div>${extractStatus(p,t)}</div>
 <div class="panel"><h2>Actor card</h2>${actorCard(p)}</div>
 <div class="panel"><div class="between"><h2>How they operate</h2>${t.techniques.length?`<small>${quantity(t.techniques.length,'technique')} · select one for quotes</small>`:''}</div>
 ${t.techniques.length?techMatrix(t):blank('No techniques held for this subject.')}
 ${t.catalog?'':'<p><small>Collect latest loads the ATT&amp;CK catalog so techniques can be checked and grouped by tactic.</small></p>'}</div>
 ${kitView(t)}
 <div class="panel"><h2>Source support</h2>${legendView()}</div>`
}
function quoteBlock(p,x){
 const d=p.docs.find(d=>d.id===x.doc)
 return `<div class="item"><blockquote>${esc(x.quote)}</blockquote>${d?`<small>${esc(d.source)} · ${esc(date(d.date))}${d.tier?' · '+esc(d.tier):''}</small> ${copyTags(d)}<br>${links(d.url,d.title)}`:'<small>Source record not in this profile.</small>'}</div>`
}
function intelDetail(v){
 const [kind,n]=String(v).split('|'),e=KINDS[kind]&&intelOf(P)[kind][+n]
 if(!e)return
 const tech=kind==='techniques',url=tech&&techUrl(e.id)
 modal(`<div class="kicker">${esc(KINDS[kind])}</div><h2>${tech?esc(e.id)+' · ':''}${esc(e.label)}</h2>${aka(e)?`<p>${aka(e)}</p>`:''}
 ${tech?`<p>${e.tactics.length?e.tactics.map(x=>tag(x)).join(' '):tag('No tactic mapped')}</p>`:''}${url?`<p>${links(url,'MITRE ATT&CK · '+e.id)}</p>`:''}
 <p>${conf(e.confidence)} ${esc(e.basis)}</p><p><small>${quantity(e.docs.length,'supporting report')} · ${quantity(+e.groups||0,'source group')}. Source support is not proof of attribution.</small></p>
 ${e.support.length?'<h3>Supporting text</h3>'+e.support.map(x=>quoteBlock(P,x)).join(''):`<h3>Source</h3><p class="muted">${e.confidence==='Catalog'&&!tech?'From the MITRE ATT&amp;CK group record only. No collected report was quoted for this entry.':'No extracted quote. The relation comes from the ATT&amp;CK catalog only.'}</p>`}`)
}
function navigatorLayer(p){
 const t=intelOf(p),score={High:3,Moderate:2,Low:1,Catalog:1},seen=new Set()
 const techniques=t.techniques.filter(e=>techUrl(e.id)&&!seen.has(e.id)&&seen.add(e.id)).map(e=>({techniqueID:e.id,score:score[e.confidence]||1,
   comment:[LEVELS.includes(e.confidence)?e.confidence:'Low',e.basis,e.support[0]?.quote].filter(Boolean).join(' · ')}))
 return {name:p.name+' · Mnemorvus',versions:{layer:'4.5',navigator:'4.9.1',attack:'16'},domain:'enterprise-attack',
   description:'Techniques extracted from cited public reporting. Score = source support.',techniques,
   gradient:{colors:['#d9e4fb','#6e9af4','#2b4170'],minValue:1,maxValue:3},
   legendItems:[{label:'High source support',color:'#2b4170'},{label:'Moderate source support',color:'#6e9af4'},{label:'Low source support or ATT&CK catalog only',color:'#d9e4fb'}]}
}
// Static report sections. Each returns '' when it has nothing to show.
function supportRows(p,list){
 return list.map(e=>`<div class="item"><b>${esc(e.label)}</b>${aka(e)} ${conf(e.confidence)} <small>${esc(e.basis)}</small> ${refs(p,e.docs,true)}${e.support[0]?`<br><small class="muted">“${esc(e.support[0].quote.slice(0,220))}${e.support[0].quote.length>220?'…':''}”</small>`:''}</div>`).join('')
}
function operateReport(p){
 const t=intelOf(p)
 let rows=''
 for(const n of [...tacticOrder(t),'Unmapped'])t.techniques.filter(e=>n==='Unmapped'?unmapped(e):e.tactics.includes(n)).forEach((e,j)=>{
   const q=e.support[0]?.quote||''
   rows+=`<tr${j?'':' class="first"'}><td>${j?'':`<b>${esc(n)}</b>`}</td><td><code>${esc(e.id)}</code> · ${esc(e.label)}${q?`<br><small class="muted">“${esc(q.slice(0,180))}${q.length>180?'…':''}”</small>`:''}</td><td>${conf(e.confidence)}<br><small>${esc(e.basis)}</small></td><td>${refs(p,e.docs,true)||'<small>ATT&amp;CK catalog</small>'}</td></tr>`
 })
 const kit=[['Tools',t.tools],['Malware',t.malware],['Platforms targeted or abused',t.platforms]].filter(x=>x[1].length).map(([h,l])=>`<h3>${h}</h3>${supportRows(p,l)}`).join('')
 if(!rows&&!kit)return ''
 return (rows?`<div class="scroll"><table class="ops"><thead><tr><th>Tactic</th><th>Technique</th><th>Source support</th><th>Sources</th></tr></thead><tbody>${rows}</tbody></table></div>`:'')+kit+
  (rows&&!t.catalog?'<p class="small muted">The local ATT&amp;CK catalog was not available, so technique identifiers and tactics are as extracted and unchecked.</p>':'')
}
function targetReport(p){
 const t=intelOf(p),trackers=Object.entries(p.counts?.trackers||{})
 const parts=[['Sectors',t.sectors],['Countries',t.countries]].filter(x=>x[1].length).map(([h,l])=>`<h3>${h}</h3>${supportRows(p,l)}`).join('')
 const listed=trackers.length?`<h3>Tracker listings</h3><p>${trackers.map(([k,v])=>tag(k+' · '+quantity(+v||0,'unverified listing'))).join(' ')}</p><p class="muted">These are unverified listings on leak-site trackers. A listing can repeat, change or remain anonymous, and does not establish that an organization was breached.</p>`:''
 return parts+listed
}
function vulnReport(p){
 if(!p.cves?.length)return ''
 return `<p class="muted">${p.kev_date?'CISA KEV snapshot from '+esc(date(p.kev_date))+'.':'CISA KEV not checked.'} Catalog inclusion alone cannot attribute exploitation to this actor.</p>`+
  p.cves.map(c=>`<div class="item">${tag(c.value)} ${c.kev?tag('In KEV','warn')+' '+esc(c.kev.vulnerabilityName)+' · added '+esc(date(c.kev.dateAdded)):p.kev_date?'No local KEV match':'Unchecked'} ${refs(p,c.docs||[],true)}</div>`).join('')
}
function gapsReport(p){
 return p.gaps?.length?`<h3>Intelligence gaps</h3><ul class="gaps">${p.gaps.map(g=>`<li>No evidence held for: ${esc(g)}</li>`).join('')}</ul>`:''
}
function methodNote(){
 return `<h3>Method</h3><div class="method">
 <p><b>Collection.</b> Reports come from public research feeds, publisher searches, optional Brave queries and manual imports. Each stored record keeps its source link, date and publisher tier. Leak-site trackers are kept apart as unverified listings.</p>
 <p><b>Model use.</b> When Kimi is enabled, eligible public research text is sent for drafting and extraction. A statement or extracted item is kept only when a literal quote from a stored report supports it. Indicators never come from the model.</p>
 <p><b>Source support.</b> High: two or more independent source groups, at least one authoritative or established research publisher. Moderate: one such group, or two or more groups of other reporting. Low: anything weaker. Catalog: MITRE ATT&amp;CK catalog relation only. Labels are computed locally.</p>
 <p><b>Limits.</b> Public reporting only. Source support is not proof of attribution, and separate groups can still share an upstream origin. Dates may be publication dates rather than activity dates.</p></div>`
}
