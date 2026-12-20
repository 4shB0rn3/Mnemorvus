'use strict';
const $=s=>document.querySelector(s)
const page=$('#page'),dialog=$('#dialog')
const esc=s=>String(s??'').replace(/[&<>"']/g,x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]))
const links=(url,title)=>/^https:\/\/[a-z0-9.-]+\//i.test(url)?`<a target="_blank" rel="noopener noreferrer" href="${esc(url)}">${esc(title)} ↗</a>`:esc(title)
const tag=(s,c='')=>`<span class="tag ${c}">${esc(s)}</span>`
const blank=t=>`<div class="blank">${esc(t)}</div>`
// Extracted activity can carry a year or a year and month only. Never show a day the source did not give.
const date=s=>!s?'Undated':/^\d{4}$/.test(s)?s:/^\d{4}-\d\d$/.test(s)?new Date(s+'-01T00:00Z').toLocaleDateString('en-GB',{month:'short',year:'numeric',timeZone:'UTC'}):new Date(s.slice(0,10)+'T00:00Z').toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric',timeZone:'UTC'})
const time=s=>new Date(s).toLocaleString('en-GB',{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'})
const act=(a,t,v='',c='')=>`<button class="${c}" data-act="${a}" data-v="${esc(v)}">${esc(t)}</button>`
const title=(heading,sub,over='')=>`<div class="lead">${over?`<div class="kicker">${esc(over)}</div>`:''}<h1>${esc(heading)}</h1><div class="sub">${esc(sub)}</div></div>`
const metrics=rows=>`<div class="metrics">${rows.map(([n,v])=>`<div class="metric"><small>${esc(n)}</small><b>${esc(v.toLocaleString())}</b></div>`).join('')}</div>`
const names=['Overview','Investigate','Indicators','Daily brief','Local reader','Reports','Sources','History']
const icons=['M3 3h7v8H3zM14 3h7v5h-7zM3 15h7v6H3zM14 12h7v9h-7z','M17 17l5 5M19 11a8 8 0 1 1-16 0 8 8 0 1 1 16 0','M12 2l9 4v6q0 6-9 10-9-4-9-10V6zM8 12l3 3 5-6','M4 4h16v16H4zM8 9h8M8 13h8M8 17h4','M3 4h18v13H9l-6 4zM8 9h8M8 13h5','M5 2h10l4 5v15H5zM9 11h6M9 15h6','M3 12h4l3-9 4 18 3-9h4','M3 5v5h5M3 10a9 9 0 1 1 2 8M12 7v5l4 2']
let O,P,rows=[],section=0,tab=0,term='',timer,collecting=false,focus='N0n',pg=0,subset=[]
// Background Kimi extraction (v2.5.2). extracting: job in progress {subject,stage}. extractDone: last outcome, shown until the next navigation.
let extracting=null,extractDone=null
const sameSubject=(s,p)=>!!s&&!!p&&[p.name,p.query].some(n=>n&&String(n).toLowerCase()===String(s).toLowerCase())
function toast(t){$('#toast').hidden=false;$('#toast').textContent=t;clearTimeout(timer);timer=setTimeout(()=>$('#toast').hidden=true,5000)}
function modal(s){$('#detail').innerHTML=s;dialog.showModal();dialog.scrollTop=0}
async function api(url,data){
 const res=await fetch('/api/'+url,data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json','X-Local-Token':O.token},body:JSON.stringify(data)})
 if(!res.ok){let error;try{error=(await res.json()).detail}catch{}throw Error(typeof error==='string'?error:'Request failed. Reload the app.')}
 return res.json()
}
async function update(){
 O=await api('overview')
 $('#sync').textContent=O.latest?'Last run '+time(O.latest):'Manual refresh'
 $('#suggest').innerHTML=O.topics.map(s=>`<option value="${esc(s)}"></option>`).join('')
}
function nav(i){
 section=+i;extractDone=null
 if(section===7&&!collecting&&!extracting&&!triaging&&!hunting)$('#status').hidden=true
 $('#nav').innerHTML=[0,1,7,2,3,4,5,6].map(j=>`<button class="${i==j?'active':''}" data-act="nav" data-v="${j}"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.6"><path d="${icons[j]}"/></svg>${names[j]}</button>`).join('')
 $('#where').innerHTML=`<span>Workspace &nbsp; / &nbsp;</span> ${names[i]}`
 window.scrollTo(0,0)
}
const quantity=(n,label,plural=label+'s')=>String(n||0)+' '+(n===1?label:plural)
let researchMode='quick'
function searchbar(q=''){
 const choices=[['quick','Quick · 3'],['standard','Standard · 6'],['deep','Deep · 12'],['local','Local only']]
 return `<form id="search"><input aria-label="Actor or family" name="q" list="suggest" required minlength="2" maxlength="100" value="${esc(q)}" placeholder="Search an actor, alias or malware family…">
 <select name="mode" aria-label="Investigation depth">${choices.map(([k,t])=>`<option value="${k}" ${researchMode===k?'selected':''}>${O.brave&&k!=='local'?t+' max':t.split(' · ')[0]}</option>`).join('')}</select>
 <button class="primary">Investigate →</button>
 <div class="between options"><small id="scope"></small><label ${O.ai?'':'hidden'}><input type="checkbox" name="kimi"> Include Kimi · paid</label></div></form>`
}
function refreshScope(){
 const el=$('#scope')
 if(!el)return
 const form=el.closest('form'),mode=form.elements.mode.value,local=mode==='local'
 el.textContent=local?'Local archive only. No external search.':(O.brave?'Up to '+({quick:3,standard:6,deep:12}[mode])+' Brave queries. ':'Brave key missing. Using public feeds and indexes. ')+'Online searches share the name with providers.'+(form.elements.kimi.checked?' Public excerpts go to Kimi.':'')
 form.elements.kimi.disabled=local
 if(local)form.elements.kimi.checked=false
}
document.addEventListener('change',e=>{if(e.target.closest('#search'))refreshScope()})
function namesView(p,print=false){
 if(!p.name_links?.length)return ''
 return '<h3>Reported names</h3>'+p.name_links.map(n=>`<div class="item"><b>${esc(n.name)}</b> ${tag(n.expand?'Official source · included':'Review name link',n.expand?'ok':'warn')} ${refs(p,n.docs,print)}<br><small>${esc(n.text)}</small></div>`).join('')
}
function draft(p){
 const ai=(p.ai||[]).slice(0,8)
 if(!ai.length)return ''
 return `<div class="panel"><h2>Kimi assessment ${tag('Draft · verify citations')}</h2>${ai.map((f,i)=>{const s=f.support||[];return `<div class="item${i?'':' bottomline'}">${i?'':'<div class="kicker">Bottom line</div>'}${esc(f.text)} ${refs(p,[...new Set(s.map(x=>x.doc))])}${s.length?`<details><summary>Supporting text</summary>${s.map(x=>`<blockquote>${esc(x.quote)} ${refs(p,[x.doc])}</blockquote>`).join('')}</details>`:''}</div>`}).join('')}</div>`
}
function traceSummary(t){
 const n=t.stats
 return `${esc(t.mode[0].toUpperCase()+t.mode.slice(1))} · ${t.queries.length}/${t.budget} Brave queries · ${quantity(n.read,'report')} read · ${n.cached||0} cached · ${n.failed||0} page errors${+n.archived>0?' · '+(+n.archived)+' from archive':''}`
}
function traceView(p){
 const t=p.discovery
 const card=`<div class="panel"><h2>Profile coverage</h2>${Object.entries(p.coverage||{}).map(([k,v])=>`<div class="between item"><span>${esc(k)}</span>${tag(v||'Missing',v?'ok':'warn')}</div>`).join('')}<p><small>Source groups count distinct reporting origins inferred for recognized public research. Review the original evidence before attributing activity.</small></p></div>`
 if(!t)return card+blank('No online investigation recorded for this subject. Choose Quick, Standard or Deep and select Investigate.')
 const n=t.stats
 return `<div class="grid"><div><div class="panel"><div class="between"><h2>Last investigation</h2><small>${time(t.started)}</small></div>
 <p>${traceSummary(t)}</p><p>${n.returned||0} search hits · ${n.blocked||0} ineligible · ${n.irrelevant||0} unrelated · ${n.repeat||0} duplicate links · ${n.rejected||0} insufficient matches · ${n.pending||0} unread candidates</p>
 ${t.queries.map(it=>`<div class="item"><div class="between">${esc(it.focus)} ${tag(it.status,it.status==='OK'?'ok':'warn')}</div>${esc(it.query)}<br><small>${quantity(it.kept,'candidate link')} from ${quantity(it.returned,'result')}</small></div>`).join('')}
 <h3>Kimi</h3>Planning · ${esc(t.planning)} ${esc(t.priorities.join(' / '))}<br>Assessment · ${esc(t.assessment)}${extractionText(t.extraction)?'<br>Extraction · '+esc(extractionText(t.extraction)):''}</div>
 <div class="panel"><h2>Report checks · ${t.pages.length} of ${t.read_limit} allowed</h2>${t.pages.map(d=>`<div class="item"><div class="between">${esc(d.source)} <span class="rowtags">${tag(d.status,d.status==='Read'?'ok':'warn')} ${copyTags(d)}</span></div>${links(d.url,d.title||d.url)}<br><small>${esc(d.tier)}</small></div>`).join('')||blank('No new pages checked. Review the search results and cache count.')}</div></div>
 <div>${card}<div class="panel"><h2>Provider results</h2>${coverage(t.providers)}</div></div></div>`
}
function news(d){
 return `<div class="item"><div class="between"><div>${tag(d.source)} ${d.unreviewed?tag('Review publisher','warn'):d.category==='Headline'?tag('Headline only'):''}</div><small>${date(d.date)}</small></div><h3>${links(d.url,d.title)}</h3><small>${esc(d.summary.slice(0,165))}${d.summary.length>165?'…':''}</small></div>`
}
function coverage(results){
 return results.map(r=>`<div class="between item"><span>${esc(r.name)}</span><span>${r.count} records · ${r.added} new &nbsp; ${tag(r.status,['OK','Cached'].includes(r.status)?'ok':['No match','No eligible matches','Key missing','Partial','Archived copy'].includes(r.status)?'warn':'bad')}</span></div>`).join('')
}
async function overview(){
 P=await api('profile?q='+encodeURIComponent(focus))
 page.innerHTML=title('Threat overview',O.starter?'Historical examples are included. Collect latest for current reporting.':'Explore published research, indicators and public claims.',new Date().toLocaleDateString('en-GB',{weekday:'long',day:'numeric',month:'long',year:'numeric'}))
 +metrics([['Catalog profiles',O.groups],['Evidence records',O.count],['Unique indicators',O.ioc_count],['Approved indicators',O.approved]])+searchbar()
 +`<div class="grid desk"><div><div class="panel"><div class="between"><h2>Relationship map</h2>${act('explore','Explore graph →',P.name,'link')}</div>
 <small>${esc(P.name)} · select a node to inspect its source</small>${graph(P,true)}
 <div class="between"><small>${P.docs.length} evidence records</small><div>${['N0n','The Gentlemen','APT29'].map(n=>act('focus',n,n,n===focus?'chip picked':'chip')).join('')}</div></div></div>
 <div class="panel"><div class="between"><h2>Source health</h2>${act('nav','Details →',6,'link')}</div>
 ${O.runs.length?coverage(O.runs[0].results.slice(0,4)):'<p class="muted">No collection runs yet. Collect latest starts a single refresh.</p>'}</div></div>
 <div><div id="watchpanel"></div><div class="panel"><div class="between"><h2>${O.starter?'Starter research':'Latest research'}</h2>${act('nav','Brief →',3,'link')}</div>
 ${O.news.filter(d=>['Research','Headline'].includes(d.category)).slice(0,5).map(news).join('')}
 </div></div></div>`
 refreshScope()
 watchPanel()
}
function evidence(d,detail){
 return `<div class="item"><div class="between"><div>${tag(d.source)} ${d.tier&&d.tier!==d.category?tag(d.tier,d.unreviewed?'warn':''):''} ${d.section_only?tag('Relevant section'):''} ${tag(d.category,d.category==='Claim'?'warn':'ok')} ${d.via_brave?tag('Matched by Brave','ok'):''} ${d.starter?tag('Historical example'):''} ${d.bundled?tag('Included research note'):''} ${d.mention_only?tag('Mention only'):''} ${d.partial?tag('Partial','warn'):''} ${copyTags(d)}</div><small>${date(d.date)}</small></div>
 <h3>${links(d.url,d.title)}</h3><p>${esc(d.summary)}</p>${d.role?`<small>${esc(d.role)} · ${esc(d.basis)}${d.pages?" · "+d.pages+" pages":""}</small><br>`:""}${d.origin?`<small>Reporting basis · ${esc(d.origin)}</small><br>`:''}${detail===true&&d.archived?`<small class="muted">${esc(ARCHIVE_NOTE)}</small><br>`:''}<small>First stored ${time(d.first)} · ${d.iocs.length} ${d.iocs.length===1?"indicator":"indicators"} ${d.tlp?'· TLP '+esc(d.tlp):''}</small>
 ${d.references?.length?`<details><summary>Publication references (${d.references.length})</summary>${d.references.map(u=>`<p>${links(u,u)}</p>`).join('')}</details>`:''}
 ${d.passages?.length?`<details><summary>Source paragraphs</summary>${d.passages.map((s,i)=>`<p>${d.page_map?tag('Page '+d.page_map[i])+' ':''}${esc(s)}</p>`).join('')}</details>`:''}</div>`
}
function guidance(p){
 let msg=[]
 if(p.docs.some(d=>d.local))msg.push('Includes local PDF evidence. Exports can contain private content.')
 if(p.docs.some(d=>d.unreviewed))msg.push('Review new publishers in Evidence. They do not count towards corroboration.')
 if(!p.official)msg.push('No exact ATT&CK profile in the local catalog. Attribution remains open.')
 if(p.official&&p.name.toLowerCase()!==p.query.toLowerCase())msg.push('Vendor names may differ in scope.')
 if(!p.iocs.length)msg.push('No structured indicators recovered from these records.')
 if(p.docs.some(d=>d.partial))msg.push('One or more sources returned incomplete data.')
 if(p.docs.some(d=>d.bundled))msg.push('Includes dated research notes shipped with the app. Check the publication for updates.')
 if(p.docs.some(d=>d.mention_only))msg.push('Indicators from passing mentions are excluded.')
 if(p.docs.some(d=>d.starter))msg.push('Includes historical starter data.')
 return msg.join(' ')
}
function facts(p,limit){
 const rest=p.docs.filter(d=>d.category!=='Claim' && d.summary)
 const strong=rest.filter(d=>['Research','Profile'].includes(d.category)&&!d.mention_only)
 const pool=strong.filter(d=>!d.unreviewed)
 const used=new Set(),origins=new Set(),out=[]
 for(const d of pool){
   const key=d.summary.toLowerCase().replace(/\s+/g,' ').trim()
   const origin=d.cluster||d.origin||d.url
   if(used.has(key)||origins.has(origin))continue
   used.add(key);origins.add(origin);out.push(d)
   if(out.length>=limit)break
 }
 return out
}
function claimInfo(p){
 const claims=p.docs.filter(d=>d.category==='Claim')
 if(!claims.length)return ''
 const dates=claims.map(d=>d.date).filter(Boolean).sort()
 let range=dates.length?date(dates[0])+(dates[0]===dates[dates.length-1]?'':' – '+date(dates[dates.length-1])):'Undated'
 const sources=[...new Set(claims.map(d=>d.source))].join(', ')
 return `<div class="notice"><b>${claims.length} claim record${claims.length===1?'':'s'} · ${esc(sources)}</b><br>${range}. A listing can repeat, change or remain anonymous. This count cannot establish how many organizations were breached.</div>`
}
function takeaway(p){
 const chosen=facts(p,3)
 const rows=chosen.map(d=>`<div class="finding"><small>${esc(d.topic||d.category)} · ${esc(d.source)} · ${date(d.date)}</small><p>${esc(d.summary.slice(0,520))}${d.summary.length>520?'…':''} ${act('source','[E'+(p.docs.indexOf(d)+1)+']',d.id,'link')}</p></div>`).join('')
 return rows+claimInfo(p)+(!chosen.length&&p.docs.length?'<p>Only leads are available. Check Evidence for provisional reports, short mentions and tracker records.</p>':'')
}
let archiveView=null,logRows=[],historyFilter='',historyMode='',historyPage=0
const when=s=>new Date(s).toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'})
const modeLabel=k=>k==='local'?'Local only':k==='extract'?'Extraction':k==='watch'?'Watchlist re-check':String(k||'').charAt(0).toUpperCase()+String(k||'').slice(1)
function route(dest,replace=false){
 const hash=dest.changes?'#changes/'+dest.changes.map(x=>encodeURIComponent(x)).join('/'):dest.id?'#history/'+dest.id:dest.i===7?'#history':''
 history[replace?'replaceState':'pushState'](dest,'',location.pathname+location.search+hash)
}
async function restore(){
 if(dialog.open)dialog.close()
 const id=location.hash.match(/^#history\/([0-9]+)$/)
 const state=history.state||{}
 if(id)return openRecord(Number(id[1]),state.tab||0,false)
 const pair=location.hash.match(/^#changes\/([0-9]+)\/([0-9]+)$/),live=location.hash.match(/^#changes\/q\/(.+)$/)
 if(pair)return openChanges(Number(pair[1]),Number(pair[2]),false)
 if(live)return openChanges('q',decodeURIComponent(live[1]),false)
 if(location.hash==='#history')return go(7)
 term=state.term||'';tab=state.tab||0
 return go(state.i||0)
}
window.addEventListener('popstate',()=>restore().catch(e=>toast(e.message)))
async function historyList(){
 const data=await api('investigations')
 if(section!==7||archiveView||compareView)return
 logRows=data
 page.innerHTML=title('Investigation history','Each search is saved automatically on this computer. Reopening a result uses no API credits.')+
 `<div class="panel"><div class="row space"><input type="search" id="logquery" aria-label="Filter investigations" placeholder="Filter by actor or search term…" value="${esc(historyFilter)}"><select id="logmode" aria-label="Investigation mode"><option value="">All modes</option>${['quick','standard','deep','local','extract','watch'].map(k=>`<option value="${k}" ${k===historyMode?'selected':''}>${modeLabel(k)}</option>`).join('')}</select></div><div id="logrows"></div></div>`
 renderHistory()
}
function renderHistory(){
 const matches=logRows.filter(r=>(!historyMode||r.mode===historyMode)&&[r.query,r.name].join(' ').toLowerCase().includes(historyFilter.trim().toLowerCase()))
 if(historyPage*25>=matches.length)historyPage=0
 $('#logrows').innerHTML=compareStrip()+`<div class="between space"><small>${quantity(matches.length,'investigation')} · Most recent first</small><div class="row">${historyPage?act('logpage','← Newer',-1):''}${(historyPage+1)*25<matches.length?act('logpage','Older →',1):''}</div></div>`+
 (matches.slice(historyPage*25,historyPage*25+25).map(r=>{
 const ready=!['Running','Unavailable'].includes(r.status)
 return `<div class="item logentry${rowDim(r)}"><div><h3>${esc(r.name)} ${r.query!==r.name?`<small>· ${esc(r.query)}</small>`:''}</h3><small>${when(r.started)} · #${r.id} · ${esc(modeLabel(r.mode))}</small>${historyExtras(r)}</div><div><div>${tag(r.status,r.status==='Saved'?'ok':'warn')} ${r.has_ai?tag(r.mode==='local'?'Cached Kimi':'Kimi draft'):''}</div><small>${ready?`${quantity(r.documents,'evidence record')} · ${quantity(r.indicators,'IOC')} · ${r.mode==='extract'?'Kimi extraction · no searches':quantity(r.queries,'Brave query','Brave queries')}`:r.status==='Running'?'Collecting evidence…':'Check local storage'}</small></div><div class="logact">${compareControl(r)}${ready&&!rowDim(r)?act('record','Reopen →',r.id,'primary'):''}</div></div>`
 }).join('')||blank(logRows.length?'No matching investigations.':'Press Investigate to save your first search here.'))
}
async function openRecord(id,at=0,push=true){
 const p=await api('investigations/'+id)
 if(!logRows.length)try{logRows=await api('investigations')}catch{}
 archiveView=p;tab=at;pg=0;compareView=null;comparePick=null
 if(push)route({id,tab})
 nav(7)
 await investigate(p.query)
}
function recordHead(p){
 const s=p.snapshot
 const note=s.status==='Reconstructed'?'Reconstructed from the last v2.3 search and the evidence available at upgrade.':s.status!=='Saved'?'This investigation ended early. Some results may be missing.':s.mode==='local'?'Local lookup. Any discovery or Kimi results shown were already in the archive.':s.mode==='extract'?'Saved after a Kimi tradecraft extraction. Read-only snapshot. Reopening it uses no API credits.':'Read-only snapshot. Reopening this investigation uses no API credits.'
 const prev=previousRecord(s,p.name)
 return `<div class="between space">${act('nav','← All investigations',7,'link')}<span class="row"><small>#${s.id} · ${when(s.started)} · ${esc(modeLabel(s.mode))}</small>${prev?act('compare','Compare with previous (#'+prev.id+')',prev.id+'|'+s.id,'small'):''}</span></div><div class="notice">${tag(s.status,s.status==='Saved'?'ok':'warn')} ${note}</div>`
}
async function investigate(q){
 term=q.trim()
 P=archiveView||(term?await api('profile?q='+encodeURIComponent(term)):null)
 const p=P
 page.innerHTML=archiveView?recordHead(p):searchbar(term)+`<div class="space row">${['N0n','The Gentlemen','APT29','Akira','TeamPCP'].map(v=>act('open',v,v,'chip')).join('')}</div>`
 if(!p){page.innerHTML+=title('Start an investigation','Choose an online search depth or select Local only for private archive lookup.')+publication();refreshScope();return}
 rows=p.iocs
 const huntLabel=huntTabLabel(p)
 if(tab===8&&!huntLabel)tab=0
 page.innerHTML+=`<div class="between"><div>${title(p.name,p.official?'ATT&CK · '+p.external+' · Associated names may differ in scope.':(p.profile_status||'Research topic')+' · review attribution against the cited sources','Investigation')}</div>
 <div class="row">${watchButton(p)}${archiveView?act('open','Live profile',p.query)+act('json','JSON ↓')+act('report','View report','','primary'):`${act('actor','Refresh actor',p.query)}${act('discover','Find research',p.name)}${act('brave',O.brave?'Brave Search':'Set up Brave',p.name,'brave-action')}${act('family','Query as malware',p.query)}${p.docs.length?act('report','View report','', 'primary'):''}`}</div></div>
 ${watchOptions(p)}${p.aliases.length?`<p class="space">Associated names &nbsp; ${p.aliases.map(a=>tag(a)).join(' ')}</p>`:''}
 <div class="tabs">${[[0,'Profile'],[7,'Tradecraft'+(intelOf(p).techniques.length?' · '+intelOf(p).techniques.length:'')],...(huntLabel?[[8,huntLabel]]:[]),[1,'Relationships'],[2,'Evidence · '+p.docs.length],[3,'IOCs · '+p.iocs.length],[4,'Timeline'],[5,'Source checks · '+p.checks.length],[6,'Discovery']].map(([i,s])=>act('tab',s,i,tab===i?'sel':'')).join('')}</div>
 <div id="case"></div>`
 refreshScope()
 loadSince(p)
 const c=$('#case')
 if(tab===0){
 c.innerHTML=`${sinceSlot(p)}${p.discovery?`<div class="notice between"><span>${traceSummary(p.discovery)} · Kimi · ${esc(p.discovery.assessment)}${extractionText(p.discovery.extraction)?' · Extraction · '+esc(extractionText(p.discovery.extraction)):''}</span>${act('tab','Review discovery →',6,'link')}</div>`:''}${draft(p)}<div class="grid"><div class="panel"><h2>Key findings</h2>${takeaway(p)||blank('No matching evidence in this archive. Try an online investigation or import a report.')}
 ${namesView(p)}${guidance(p)?`<div class="notice">${esc(guidance(p))}</div>`:''}
 ${p.edges.length?`<h3>Documented associations</h3>${p.edges.filter(e=>e.kind!=='Associated name').slice(0,12).map(e=>act('source',e.kind+' · '+e.label,e.doc,'chip')).join('')}`:''}</div>
 <div><div class="panel"><div class="between"><h2>Evidence quality</h2>${act('tab','Review →',5,'link')}</div>
 <p>${quantity(p.counts.publishers,'recognized research publisher')} · ${quantity(p.counts.groups,'source group')}</p>
 ${p.gaps?.length?`<p><small>Missing · ${esc(p.gaps.join(', '))}</small></p>`:''}
 ${tag(p.counts.overlap+' shared IOCs')} ${tag(p.checks.length+' review flags',p.checks.length?'warn':'')} ${act('tab','Timeline →',4,'link')}
 </div><div class="panel"><div class="between"><h2>Relationships</h2>${act('tab','Explore →',1,'link')}</div>${graph(p,true)}</div></div></div>`+publication()
 }else if(tab===1)c.innerHTML=graph(p)
 else if(tab===2)c.innerHTML=publication()+`<div class="panel">${p.docs.filter(d=>d.category!=='Claim').map(evidence).join('')}${claimInfo(p)}${p.docs.some(d=>d.category==='Claim')?`<details><summary>Show individual tracker records</summary>${p.docs.filter(d=>d.category==='Claim').map(evidence).join('')}</details>`:''}${p.docs.length?'':blank('No evidence found.')}</div>`
 else if(tab===4)c.innerHTML=`<div class="panel"><h2>Activity and reporting</h2>${timelineView(p)}</div>`
 else if(tab===5)c.innerHTML=`<div class="panel"><h2>Source checks</h2>${checksView(p)}</div>`
 else if(tab===6)c.innerHTML=traceView(p)
 else if(tab===7){
 c.innerHTML=tradecraftView(p)
 // Pick up an extraction that is still running after a reload or after navigating away and back.
 if(!archiveView&&!extracting)api('status').then(s=>{if(s.running&&s.job==='extract'&&sameSubject(s.subject,p))return watchExtract(s)}).catch(e=>toast(e.message))
 }
 else if(tab===8)c.innerHTML=huntView(p)
 else c.innerHTML=repo()
 if(tab===3)filterRows()
}
function publication(){
 if(archiveView)return ''
 return `<div class="panel"><h2>Import research</h2><p class="muted">Paste up to 12 supported public HTTPS articles or PDF links, one per line. Online investigations can also read eligible articles from new publishers through Brave.</p>${pdfForm()}${pageForm()}<details><summary>Publishers for direct imports</summary><p>${esc(O.publishers.join(' · '))}</p></details><p></p>
 <form id="pub"><textarea aria-label="Publication links" name="url" rows="3" required placeholder="https://…"></textarea><button>Import evidence</button></form></div>`
}
function repo(){
 return `<div class="panel"><div class="between"><h2>Indicator review</h2>${archiveView?tag('Read only'):'<a class="btn" href="/api/export">All approved · CSV ↓</a>'}</div>
 <p class="muted">${archiveView?'Review decisions are shown as saved.':'Approval applies to the value across the workspace.'} A source date isn't proof of current activity.</p><div id="tbar">${triageBar()}</div>
 <div class="row space"><input aria-label="Filter indicators" id="find" placeholder="Filter value, type or source…"><select id="verdict" aria-label="Verdict"><option>All</option><option>Pending</option><option>Approved</option><option>Rejected</option></select><select id="overlap" aria-label="Publication overlap"><option value="0">All sources</option><option value="1">Multiple publishers</option><option value="2">Multiple source groups</option></select><span id="autochip">${autoChip()}</span></div>
 <div id="irows"></div></div>`
}
function filterRows(){
 let q=$('#find').value.toLowerCase(),s=$('#verdict').value
 const mode=$('#overlap').value
 subset=rows.filter(r=>(!autoOnly||r.auto===true)&&(mode==='0'||(mode==='1'?r.publishers:r.groups)>1)&&(s==='All'||r.status===s)&&[r.kind,r.value,...r.evidence.map(e=>e.source+' '+e.title+' '+e.context)].join(' ').toLowerCase().includes(q))
 if(pg*40>=subset.length)pg=0
 const vtCol=hasVt(rows)
 if($('#autochip'))$('#autochip').innerHTML=autoChip()
 $('#irows').innerHTML=`<div class="between"><small>${subset.length} matching · page ${pg+1}</small><div>${pg?act('back','←'):''}${subset.length>(pg+1)*40?act('forward','→'):''}</div></div>
 <div class="scroll"><table><thead><tr><th>Indicator</th><th>Type</th><th>Source date</th>${vtCol?'<th>VirusTotal</th>':''}<th>Review</th></tr></thead>
 <tbody>${subset.slice(pg*40,pg*40+40).map((r,i)=>`<tr><td>${act('inspect',r.value,i+pg*40,'mono link')}<br><small>${esc(r.evidence[0].source)} · ${r.sources.length} records · ${r.publishers} publishers</small></td><td>${esc(r.kind)}</td><td>${date(r.date)}</td>${vtCol?`<td class="vtcell">${vtCell(r)}</td>`:''}<td>${tag(r.status,r.status==='Approved'?'ok':r.status==='Rejected'?'bad':'warn')}${autoTag(r)}</td></tr>`).join('')}</tbody></table></div>`+(!subset.length?blank('No indicators in this selection.'):'')
}
function inspect(i){
 const r=subset[i]
 modal(`<h2>${esc(r.kind)} · ${tag(r.status)}${autoTag(r)}</h2>${'vt' in r?`<p class="vtline">VirusTotal · ${vtCell(r)}</p>`:''}${r.auto===true&&r.status==='Approved'&&!archiveView?'<p class="small muted">Approved automatically from VirusTotal verdicts. A decision you choose below replaces it.</p>':''}<code>${esc(r.value)}</code><div class="row space">${archiveView?'':['Approved','Pending','Rejected'].map(k=>act('review',k,i+'|'+k,r.status===k?'primary':'')).join('')}</div>
 <p>Review the original context before approval. A published value can describe legitimate software or shared infrastructure.</p>
 ${archiveView?'':extraLookups(r,i)} ${!archiveView&&O.vt&&!['URL','Endpoint'].includes(r.kind)?act('vt','Send value to VirusTotal',i):''}<p id="vt"></p>${r.evidence.map(e=>`<div class="item">${links(e.url,e.title)}<p>${esc(e.context)}</p><small>${esc(e.source)} · ${date(e.date)} ${e.page?"· page "+e.page:""}</small></div>`).join('')}`)
}
function brief(){
 page.innerHTML=title('Daily brief','Publication dates use UTC. Victim claims are unconfirmed. Items with unknown dates are excluded from time windows.')+watchLead()+
 `<div class="between space"><div class="row"><select id="period" aria-label="Brief period"><option value="1">Today (UTC)</option><option value="7" selected>Last 7 days</option><option value="30">Last 30 days</option><option value="0">All dates</option></select><input id="bf" placeholder="Filter by actor or organization" aria-label="Filter by actor or organization"></div>${act('print','Print / PDF','','noprint')}</div><div id="briefbody"></div>`
 briefbody()
}
function briefbody(){
 const days=+$('#period').value,q=$('#bf').value.toLowerCase(),since=new Date(Date.now()-86400000*(days-1)).toISOString().slice(0,10)
 let records=O.news.filter(d=>(!days||(d.date>=since&&d.date<=new Date().toISOString().slice(0,10)))&&[d.title,d.summary].join(' ').toLowerCase().includes(q))
 let section=(t,d)=>`<div class="panel"><h2>${t} · ${d.length}</h2>${d.slice(0,35).map(news).join('')||blank('No matching items. Try Collect latest or widen the date range.')}${d.length>35?'<small>Showing the 35 most recent. Refine the filter to narrow results.</small>':''}</div>`
 $('#briefbody').innerHTML=`<div class="grid">${section('Research',records.filter(d=>['Headline','Research','Pulse'].includes(d.category)))}${section('Ransomware claims',records.filter(d=>d.category==='Claim'))}</div>`
}
function reports(){
 page.innerHTML=title('Reports','Saved snapshots preserve the findings and review decisions at the time of capture.')+`<div class="panel">${O.reports.map(r=>`<div class="item between"><div><h3>${esc(r.name)}</h3><small>${time(r.created)} · #${r.id}</small></div>${act('saved','Read report →',r.id)}</div>`).join('')||blank('Open a profile, select View report and save a snapshot.')}</div>`
}
function report(p,id){
 P=p
 const cite=uid=>{const n=p.docs.findIndex(d=>d.id===uid)+1;return n?`<a href="#e${n}">[E${n}]</a>`:''}
 const candidates=p.iocs.filter(i=>i.status!=='Rejected')
 const claims=p.docs.filter(d=>d.category==='Claim')
 const ai=(p.ai||[]).slice(0,8),local=facts(p,3)
 const label=`<p>${tag('Analytical draft · verify against cited evidence')} <small>${esc(p.provider||'Kimi')}</small></p>`
 const stmt=s=>{const sup=s.support||[];return `<p>${esc(s.text)} ${sup.length?refs(p,[...new Set(sup.map(x=>x.doc))],true):cite(s.doc)}</p>${sup.map(x=>`<blockquote>${esc(x.quote)} ${cite(x.doc)}</blockquote>`).join('')}`}
 const bottom=ai.length?label+`<div class="bottomline">${stmt(ai[0])}</div>`:
  `<p>${tag('Locally generated')} <small>Selected from stored source summaries. No model involved.</small></p>`+(local.length?'':'<p>Evidence is limited to leads. Verify the sources before drawing conclusions.</p>')+
  local.map(d=>`<div class="finding"><small>${esc(d.topic||d.category)} · ${esc(d.source)} · ${date(d.date)}</small><p>${esc(d.summary)} ${refs(p,[d.id],true)}</p></div>`).join('')+claimInfo(p)
 const hasGraph=networkData(p).all.length
 // Techniques, tools and malware are listed in section 04 and names in the actor card. The text list keeps the rest.
 const covered=['Technique','Tool','Malware','Associated name','Reported alias','Name lead']
 const related=(p.edges||[]).filter(e=>e&&!covered.includes(e.kind))
 const listings=claims.length?`<details><summary>Individual unverified listings (${claims.length})</summary>${claims.map(d=>`<p id="e${p.docs.indexOf(d)+1}">${date(d.date)} · ${links(d.url,d.title)} ${cite(d.id)}</p>`).join('')}</details>`:''
 const sections=[
 ['Bottom line',bottom],
 ['Key judgments',ai.length>1?label+ai.slice(1).map(stmt).join(''):''],
 ['Actor card',actorCard(p,true)],
 ['How they operate',operateReport(p)],
 ['Who they target',targetReport(p)],
 ['What to hunt',huntReport(p)],
 ['Vulnerabilities',vulnReport(p)],
 ['Relationships',hasGraph||related.length?(hasGraph?graph(p,true,true):'')+(related.length?`<p>${related.slice(0,24).map(e=>`<b>${esc(e.kind)}</b> · ${esc(e.label)} ${cite(e.doc)}`).join(' &nbsp; / &nbsp; ')}${related.length>24?` &nbsp; <small class="muted">+${related.length-24} more in the app</small>`:''}</p>`:''):''],
 ['Indicator evidence',candidates.length?`<p class="muted">Dates refer to source records. Approval is a personal review decision. Rejected values are excluded from this table.</p>
 <div class="scroll"><table><thead><tr><th>Type / value</th><th>Source context</th><th>Review</th></tr></thead><tbody>${candidates.map(i=>`<tr><td style="width:43%">${esc(i.kind)}<br><code>${esc(i.value)}</code></td><td>${i.publishers!=null?`<small>${i.publishers} publishers · ${i.groups} groups</small><br>`:''}${i.evidence.map(e=>esc(e.context)+' '+cite(e.id)+(e.page?' p. '+esc(e.page):'')+' · '+date(e.date)).join('<br>')}</td><td>${esc(i.status)}</td></tr>`).join('')}</tbody></table></div>${listings}`:''],
 ['Activity and reporting',p.timeline?.length?timelineView(p,true):''],
 ['Source checks and intelligence gaps',(p.counts?checksView(p,true,true):'')+gapsReport(p)+(guidance(p)?`<div class="notice"><b>Assessment limits</b><br>${esc(guidance(p))} A repeated reference can describe the same original publication. Review each source before attributing activity.</div>`:'')],
 ['Sources and method',`${p.discovery?`<p>${traceSummary(p.discovery)} · ${time(p.discovery.started)}</p>`:''}
 ${(p.history||[]).length?p.history.map(r=>`<p class="small">${esc(r.topic)} · ${date(r.started)} · ${r.results.map(t=>esc(t.name)+' — '+esc(t.status)).join(' / ')}</p>`).join(''):'<p>No matching collection run on record. Local archive only.</p>'}
 ${p.docs.map((d,i)=>d.category==='Claim'?'':`<div class="item" id="e${i+1}"><b>[E${i+1}] ${esc(d.source)} · ${esc(d.title)}</b>${d.archived||d.imported?' '+copyTags(d).trim():''}<br><small>${date(d.date)} · ${d.tier?'Tier · '+esc(d.tier)+" · ":""}${esc(d.role||d.category)} · ${d.basis?esc(d.basis)+" · ":""}${d.via_brave?'Matched by Brave · ':''}${d.starter?'Historical example · ':''}${d.bundled?'Included note · '+esc(d.origin)+' · ':''}${d.tlp?'TLP '+esc(d.tlp)+' · ':''}stored ${date(d.first)}</small>${d.archived?`<br><small class="muted">${esc(ARCHIVE_NOTE)}</small>`:''}<br><span class="small">${links(d.url,d.url)}</span>${Array.isArray(d.also)&&d.also.length?`<br><small class="muted">Also stored at: ${d.also.map(u=>links(String(u),String(u))).join(', ')}</small>`:''}</div>`).join('')}
 ${candidates.length?'':listings}${methodNote()}`]
 ].filter(([,b])=>String(b).trim())
 const research=p.docs.filter(d=>d.category==='Research'&&!d.mention_only).length
 page.innerHTML=`<div class="between space noprint">${archiveView?act('recordback','← Investigation'):act('open','← Live profile',p.query)}<div class="row">
 ${archiveView?tag('History #'+archiveView.snapshot.id,'ok'):!id?act('save','Save snapshot')+(O.ai?act('ai','Assess with '+O.ai+' & save'):''):tag('Saved #'+id,'ok')}
 ${act('html','HTML ↓')+act('json','JSON ↓')+act('print','Print / PDF','','primary')}</div></div>
 <article class="paper"><div class="between"><div class="kicker">Mnemorvus &nbsp; / &nbsp; Intelligence report</div><small>Generated ${esc(String(p.created||'').slice(0,16).replace('T',' '))} UTC</small></div>
 <h1>${esc(p.name)}</h1><p class="muted">${p.official?'ATT&CK group · '+esc(p.external):esc(p.profile_status||'Research topic')} · Personal research</p>
 <p class="counts">${quantity(p.docs.length,'source')} held (${quantity(research,'research report')}) · ${p.counts?quantity(p.counts.groups,'independent source group')+' · ':''}${quantity(candidates.length,'indicator')} under consideration${claims.length?' · '+quantity(claims.length,'unverified listing'):''}</p>
 <p class="handling">Personal research compiled from public reporting. Verify before acting.</p>${p.warning?`<p>${esc(p.warning)}</p>`:''}
 ${sections.map(([h,b],i)=>`<h2>${String(i+1).padStart(2,'0')} &nbsp; ${h}</h2>${b}`).join('\n')}
 </article>`
}
function download(t,mime,ext,name){
 const url=URL.createObjectURL(new Blob([t],{type:mime}))
 const a=document.createElement('a');a.href=url;a.download=name||'Mnemorvus_'+P.name.replace(/[^a-z0-9_-]/gi,'_')+'_'+P.created.slice(0,10)+(P.snapshot?'_'+P.snapshot.id:'')+'.'+ext;a.click()
 setTimeout(()=>URL.revokeObjectURL(url),2000)
}
function localReader(){
 page.innerHTML=title('Local reader','Search your authorized Telegram archive. These messages stay separate from AI and report exports.')+
 `<div class="panel"><form id="reader"><input name="q" aria-label="Find messages" required placeholder="Literal name, CVE or indicator"><button>Search messages</button></form>
 <div class="space">${O.reader?act('telegram','Sync permitted channels'):'<small>See README to connect a fresh session or use a local copy of your old message database.</small>'}</div><div id="messages"></div></div>`
}
function sources(){
 page.innerHTML=title('Sources','Each collection is manual. Missing keys, network errors and partial results are reported separately.')+
 `${servicePanel()}<div class="panel"><h2>CISA Known Exploited Vulnerabilities</h2><form id="kev"><input name="q" placeholder="CVE, vendor or product…" aria-label="Search KEV"><button>Search catalog</button></form><div id="kevrows"></div></div>
 <div class="grid"><div class="panel"><h2>Collection history</h2>${O.runs.map((r,i)=>`<details ${i?'':'open'}><summary>${esc(r.topic)} · ${time(r.started)}</summary>${coverage(r.results)}${r.results.filter(k=>k.name==='Brave Search'&&k.matches).map(braveResults).join('')}</details>`).join('')||blank('No collection runs yet.')}</div>
 <div class="panel"><h2>Collection scope</h2>${[['Online investigation','Quick, Standard and Deep allow up to 3, 6 or 12 Brave queries. New publishers require relevant public article text and remain provisional. Select Discovery on the profile for details.'],['Daily','ATT&CK catalog every seven days, RansomLook and ransomware.live claims, KEV, Feodo Tracker, publication feeds and up to ten research pages. ThreatFox adds recent indicators with an abuse.ch key.'],['Historical reports','Find research and Refresh actor check a locally cached Malpedia bibliography. Actor refresh also follows ATT&CK references.'],['Daily feeds and indexes',O.feeds.join(' · ')],['Refresh actor','Checks Malpedia and sends the name to OTX if configured. Refreshes both trackers and follows up to eight matching archive or reference links.'],['Find research','Refreshes publisher feeds and indexes, checks eight publisher searches and follows matching reports and linked PDFs. '+(O.brave?'Brave Search enabled.':'Add BRAVE_SEARCH_API_KEY for broader search.')],['Query as malware','Checks a family name in Malpedia, ThreatFox and URLhaus. Avoid using actor names as malware.'],['Optional AI',O.ai?'Only on request. Sends the subject and public research sentences to '+O.ai+'.':'Disabled. Local reports include linked evidence without an AI key.'],['Optional lookups','Indicators can be sent individually to enabled services. MalwareBazaar, GreyNoise and urlscan.io use metadata or existing results only.'],['VirusTotal',O.vt?'Optional per-value checks in indicator review.':'No key configured.'],['Local reader','Separate manual sync. Messages are never passed to models.']].map(([a,b])=>`<div class="item"><h3>${a}</h3>${esc(b)}</div>`).join('')}</div></div>`
}
async function go(i){
 archiveView=null;compareView=null
 nav(+i)
 switch(+i){
 case 0:return overview()
 case 1:return investigate(term)
 case 2:pg=0;rows=await api('iocs');page.innerHTML=title('Indicator repository','Select a value to examine its provenance, date and role before approving it.')+repo();filterRows();break
 case 3:brief();break
 case 4:localReader();break
 case 5:reports();break
 case 6:return sources()
 case 7:return historyList()
 }
}
async function collect(mode,q){
 if(collecting)return toast('A collection is in progress.')
 await api('collect',{mode,q});await watch()
}
async function watch(){
 collecting=true;$('#refresh').disabled=true
 try{
 let state
 do{
 state=await api('status')
 // An extraction job is not a collection: hand it to its own poller and do not report a finished collection.
 if(['extract','triage','hunt'].includes(state.job)){if(state.running)Promise.resolve(resumeJob(state)).catch(e=>toast(e.message));return}
 $('#status').hidden=false
 if(/^Watchlist ·/.test(String(state.stage||'')))$('#status').innerHTML=`<span class="spin" aria-hidden="true"></span> ${esc(state.stage)}. You can continue browsing.`
 else $('#status').textContent=state.trace?state.trace.stage+' · '+state.trace.queries.length+'/'+state.trace.budget+' Brave queries':'Collecting · '+state.results.length+' sources checked. You can continue browsing.'
 if(state.running)await new Promise(r=>setTimeout(r,900))
 }while(state.running)
 await update()
 const failures=state.results.filter(r=>!['OK','Cached','No match','No eligible matches','Archived copy'].includes(r.status))
 const archivedFeeds=state.results.filter(r=>r.status==='Archived copy').length
 $('#status').innerHTML=`<div class="between">${quantity(state.results.reduce((a,r)=>a+r.added,0),'new record')} · ${state.results.filter(r=>['No match','No eligible matches'].includes(r.status)).length} searches with no matches · ${failures.length} skipped, partial or failed${archivedFeeds?' · '+archivedFeeds+' read from an archived copy':''}. ${act('nav','Review sources →',6,'link')}</div>`
 const brave=state.results.find(r=>r.name==='Brave Search')
 if(brave?.matches)$('#status').insertAdjacentHTML('beforeend',braveResults(brave))
 if(state.history_id)$('#status').insertAdjacentHTML('beforeend',`<div>${act('record','Reopen investigation #'+state.history_id+' →',state.history_id,'link')}</div>`)
 if(watchOutcome(state))$('#status').insertAdjacentHTML('beforeend',watchOutcome(state))
 liveChanges=null;huntPack=null
 if(section===7)$('#status').hidden=true
 if(!archiveView&&!$('.paper')&&!dialog.open)await go(section)
 }finally{collecting=false;$('#refresh').disabled=false}
}
function paintExtract(){
 const el=$('#xbar')
 if(el&&P&&!archiveView)el.outerHTML=extractStatus(P,intelOf(P))
}
async function watchExtract(state){
 if(extracting)return
 extracting={subject:state.subject||'',stage:state.stage||''};extractDone=null
 try{
 for(;;){
   if(state.stage)extracting.stage=state.stage
   if(state.subject)extracting.subject=state.subject
   $('#status').hidden=section===7
   $('#status').innerHTML=`<div class="between"><span><span class="spin" aria-hidden="true"></span> ${esc(extracting.stage||'Kimi · extracting tradecraft')}${extracting.subject?' · '+esc(extracting.subject):''}. You can continue browsing.</span></div>`
   paintExtract()
   if(!state.running||state.job!=='extract')break
   await new Promise(r=>setTimeout(r,1500))
   state=await api('status')
 }
 }catch(e){extracting=null;paintExtract();throw e}
 const subject=extracting.subject;extracting=null
 if(state.job!=='extract'){$('#status').hidden=true;return paintExtract()}
 const x=state.extract&&typeof state.extract==='object'?state.extract:{}
 const failed=!!x.error&&!(+x.stored)
 extractDone={subject,error:failed?String(x.error):'',history_id:state.history_id??null,
   summary:String(x.summary||(failed?'No result · '+x.error:'Extraction finished'))}
 $('#status').innerHTML=`<div class="between"><span>${tag(failed?'Extraction failed':'Extraction finished',failed?'warn':'ok')} ${esc(subject)} · ${esc(extractDone.summary)}</span>${extractDone.history_id!=null?act('record','Saved as investigation #'+extractDone.history_id+' →',extractDone.history_id,'link'):''}</div>`
 $('#status').hidden=section===7
 const done=extractDone
 await update()
 liveChanges=null;huntPack=null
 if(section===1&&!archiveView&&!$('.paper')&&!dialog.open&&sameSubject(subject,P)){await investigate(term);extractDone=done;paintExtract()}
 else paintExtract()
}
async function action(a,v){
 if(await action26(a,v))return
 switch(a){
 case 'nav':extractDone=null;tab=0;route({i:+v,term});return go(v)
 case 'record':return openRecord(+v)
 case 'recordback':window.scrollTo(0,0);return investigate(archiveView.query)
 case 'logpage':historyPage+=+v;renderHistory();return window.scrollTo(0,0)
 case 'explore':await action('open',v);return action('tab',1)
 case 'focus':focus=v;return overview()
 case 'brave':
 if(!O.brave){modal(braveSetup());return}
 if(window.confirm('Send “'+v+'” to Brave Search for one web query? Mnemorvus will check supported public reports.'))return collect(a,v)
 return
 case 'discover':
 if(!window.confirm('Search SOCRadar, SOC Prime, Cyble, CybelAngel, The DFIR Report, Unit 42, Securelist and Check Point Research'+(O.brave?' and Brave Search':'')+' for this name and refresh the public feeds?'))return
 return collect(a,v)
 case 'daily':case 'actor':case 'family':case 'telegram':return collect(a,v)
 case 'open':extractDone=null;liveChanges=null;huntPack=null;term=v;tab=pg=0;route({i:1,term});return go(1)
 case 'tab':extractDone=null;tab=+v;pg=0;route(archiveView?{id:archiveView.snapshot.id,tab}:{i:1,term,tab},true);await investigate(term);if(tab===1)$('.tabs').scrollIntoView({block:'start'});return
 case 'close':return dialog.close()
 case 'source':{let d=P.docs.find(x=>x.id===v);if(d)modal(evidence(d,true));break}
 case 'inspect':return inspect(+v)
 case 'intel':return intelDetail(v)
 case 'navigator':return download(JSON.stringify(navigatorLayer(P),null,2),'application/json','navigator.json')
 case 'extract':{
 if(archiveView||!O.ai)return
 if(!window.confirm('Send eligible public research excerpts about “'+v+'” to Kimi for tradecraft extraction? This uses paid requests. Local PDF text and reader messages are excluded.'))return
 if(extracting)return toast('An extraction is already running.')
 const job=await api('extract',{q:v})
 // The server answers at once and works in the background. Poll /api/status for progress.
 const seed=job&&typeof job==='object'?job:{}
 watchExtract({...seed,running:true,job:'extract',subject:seed.subject||v,stage:seed.stage||'Kimi · extracting tradecraft'}).catch(e=>toast(e.message))
 return}
 case 'forward':pg++;return filterRows()
 case 'back':pg--;return filterRows()
 case 'netleaf':case 'nethub':case 'netroot':case 'mapstep':case 'fit':case 'zoom':case 'expandmap':case 'allnodes':case 'evidencelist':return networkAction(a,v)
 case 'review':{
 let [i,mode]=v.split('|'),r=subset[i];await api('review',{value:r.value,mode})
 r.status=mode;if(mode!=='Approved'||r.auto)delete r.auto;huntPack=null;dialog.close();filterRows();await update();return toast('Decision saved')}
 case 'enrich':{
 const [mode,i]=v.split('|')
 try{$('#vt').textContent=(await api('lookup',{mode,value:subset[i].value})).context}
 catch(e){$('#vt').textContent=e.message}break}
 case 'vt':{
 try{const r=await api('vt',{value:subset[v].value});$('#vt').textContent=Object.entries(r).map(([k,n])=>k+' '+n).join(' · ')}
 catch(e){$('#vt').textContent=e.message}break}
 case 'report':{
 let p=archiveView||await api('profile?q='+encodeURIComponent(term))
 // Live profiles carry hunt counts only. Attach the full pack so the report can list the queries.
 if(!archiveView&&asObj(p.hunt)&&!fullPack(p.hunt)&&(num(p.hunt.indicator)+num(p.hunt.behaviour))>0)try{p={...p,hunt:await api('hunt?q='+encodeURIComponent(p.query||p.name))}}catch{}
 report(p);window.scrollTo(0,0);break}
 case 'save':case 'ai':{
 if(a==='ai'&&!window.confirm('Send the subject and passages from up to 14 public reports to Kimi for a paid assessment? This can use up to seven paid requests, six to extract tradecraft from reports not yet read and one for the draft. Local PDF text and reader messages are excluded.'))return
 if(a==='ai')toast('Drafting and checking citations…')
 const r=await api('save',{q:P.query,mode:a});await update();return action('saved',r.id)}
 case 'saved':report(await api('saved/'+v),v);window.scrollTo(0,0);break
 case 'print':window.print();break
 case 'json':download(JSON.stringify(P,null,2),'application/json','json');break
 case 'html':{
 const css=await (await fetch('/static/style.css')).text()+'\n'+await (await fetch('/static/night.css')).text()
 download('<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mnemorvus · '+esc(P.name)+'</title><style>'+css+'.paper{max-width:980px;margin:auto}</style><body>'+$('.paper').outerHTML+'</body></html>','text/html','html');break}
 }
}
document.addEventListener('click',async e=>{
 const el=e.target.closest('[data-act]');if(!el)return
 if(el.tagName==='BUTTON')el.disabled=true
 try{await action(el.dataset.act,el.dataset.v||'')}catch(e){toast(e.message)}
 finally{if(el.tagName==='BUTTON'&&!(el.id==='refresh'&&collecting))el.disabled=false}
})
document.addEventListener('submit',async e=>{
 e.preventDefault()
 const data=new FormData(e.target),q=data.get('q')
 try{
 if(e.target.id==='search'){
 researchMode=data.get('mode')||'local'
 const ai=data.has('kimi')&&researchMode!=='local'
 if(ai&&!window.confirm('Send the subject and public research excerpts to Kimi? This can use up to '+({quick:'5',standard:'10',deep:'14'}[researchMode])+' paid requests. Reports already extracted are not sent again.'))return
 if(researchMode!=='local'&&collecting)return toast('A collection is in progress.')
 const mode=researchMode
 const form=e.target
 if(form.dataset.submitting)return
 form.dataset.submitting='yes'
 try{
 const job=mode==='local'?await api('investigations',{q:q.trim()}):await api('collect',{q:q.trim(),mode,value:ai?'kimi':''})
 if(form.isConnected)await action('open',q.trim())
 if(mode!=='local')await watch()
 else{
 $('#status').hidden=false
 $('#status').innerHTML=`Local investigation saved · ${act('record','Reopen #'+job.id,job.id,'link')}`
 }
 }finally{delete form.dataset.submitting}
 }
 if(e.target.id==='pdf')return await readPdf(data,e.target)
 if(e.target.id==='savedpage')return await readPage(data,e.target)
 if(e.target.id==='kev')return await kevView(q)
 if(e.target.id==='pub'){
 const urls=[...new Set(data.get('url').replace(/\\/g,'').trim().split(/\s+/).filter(Boolean))]
 if(!urls.length||urls.length>12)return toast('Paste 1–12 publication URLs.')
 if(collecting)return toast('A collection is in progress.')
 await api('collect',{mode:'batch',urls});await watch()
 }
 if(e.target.id==='reader'){
 const hits=await api('reader',{q})
 $('#messages').innerHTML=hits.map(m=>`<div class="item"><small>${esc(m.channel)} · ${date(m.date)} · #${m.id}</small><p>${esc(m.body)}</p></div>`).join('')||blank('No local messages match. Check the last sync.')
 }
 }catch(e){toast(e.message)}
})
document.addEventListener('input',e=>{
 if(['logquery','logmode'].includes(e.target.id)){historyFilter=$('#logquery').value;historyMode=$('#logmode').value;historyPage=0;renderHistory()}
 if(['find','verdict','overlap'].includes(e.target.id)){pg=0;filterRows()}
 if(['period','bf'].includes(e.target.id))briefbody()
})
;(async()=>{await update();await restore();const s=await api('status');if(s.running)await(['extract','triage','hunt'].includes(s.job)?resumeJob(s):watch())})().catch(e=>toast(e.message))

