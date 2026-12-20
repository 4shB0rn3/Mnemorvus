// v2.6 parts B and C · what changed, watchlist, VirusTotal triage of indicators, hunt pack.
// Every field read here can be missing (older snapshots, older server). Nothing throws and nothing empty is shown.
const asArr=x=>Array.isArray(x)?x:[]
const asObj=x=>x&&typeof x==='object'&&!Array.isArray(x)?x:null
const num=x=>Number.isFinite(+x)?+x:0
const norm=s=>String(s??'').toLowerCase().replace(/[\W_]+/g,' ').trim()
const pause=ms=>new Promise(r=>setTimeout(r,ms))
const stamp=s=>{const d=new Date(s);return !s||isNaN(d)?'':d.toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'})}
const dayMonth=s=>{const d=new Date(String(s||'').slice(0,10)+'T00:00Z');return !s||isNaN(d)?'':d.toLocaleDateString('en-GB',{day:'numeric',month:'short',timeZone:'UTC'})}
const shortDay=s=>{const d=new Date(s);return !s||isNaN(d)?'':d.toLocaleDateString('en-GB',{day:'numeric',month:'short'})}

// ---------------------------------------------------------------------------------------------------------
// B1 · What changed
const DIFF_KEYS=['reports','names','techniques','tools','malware','platforms','sectors','countries','activity','cves','indicators','judgments']
const DIFF_LABELS={reports:'Reports',names:'Names',techniques:'Techniques',tools:'Tools',malware:'Malware',platforms:'Platforms',sectors:'Sectors',countries:'Countries',activity:'Activity',cves:'CVEs',indicators:'Indicators',judgments:'Judgments'}
let compareView=null,comparePick=null,liveChanges=null
function cleanDiff(d){
 d=asObj(d)||{}
 const secs=asArr(d.sections).filter(s=>asObj(s)&&s.key!=null)
 const byKey=new Map(secs.map(s=>[String(s.key),s]))
 const keys=[...DIFF_KEYS,...[...byKey.keys()].filter(k=>!DIFF_KEYS.includes(k))]
 const items=x=>asArr(x).filter(i=>asObj(i)&&String(i.label??'').trim())
 const sections=keys.map(k=>{const s=byKey.get(k);return s?{key:k,label:String(s.label||DIFF_LABELS[k]||k),added:items(s.added),removed:items(s.removed),changed:items(s.changed)}:null})
  .filter(s=>s&&(s.added.length||s.removed.length||s.changed.length))
 return {subject:String(d.subject||''),from:asObj(d.from),to:asObj(d.to),summary:String(d.summary||''),total:num(d.total),sections}
}
const endLabel=(e,live)=>e&&e.id!=null?`#${esc(e.id)}${stamp(e.captured)?' ('+esc(stamp(e.captured))+')':''}`:live?'Live profile'+(stamp(e?.captured)?' ('+esc(stamp(e.captured))+')':''):'—'
function diffItem(it,kind,newer){
 const more=/^\+\d+ more$/.test(String(it.label).trim())
 const ref=String(it.ref||'')
 const doc=ref&&newer&&asArr(newer.docs).some(d=>d&&d.id===ref)
 const label=doc?`<button class="link" data-act="source" data-v="${esc(ref)}">${esc(it.label)}</button>`:more?`<span class="muted">${esc(it.label)}</span>`:esc(it.label)
 const move=(kind==='changed'||kind==='chg'||kind==='change')&&(it.from||it.to)?`<div class="fromto">${esc(it.from||'—')} → ${esc(it.to||'—')}</div>`:''
 return `<li>${label}${move}${it.detail?`<small>${esc(it.detail)}</small>`:''}</li>`
}
function diffGroup(list,kind,head,newer){
 if(!list.length)return ''
 return `<div class="dgroup d-${kind}"><div class="dhead">${head} · ${list.length}</div><ul>${list.map(i=>diffItem(i,kind,newer)).join('')}</ul></div>`
}
function changesView(v){
 const d=v.d,subject=d.subject||v.newer?.name||v.q||''
 const ends=`${esc(subject)} · ${endLabel(d.from,false)} → ${endLabel(d.to,v.live)}`
 const opens=[d.from?.id!=null?act('record','Open #'+d.from.id,d.from.id):'',d.to?.id!=null?act('record','Open #'+d.to.id,d.to.id):v.live?act('open','Live profile',v.q):'']
 const body=d.sections.length?d.sections.map(s=>{
   const parts=[s.added.length&&s.added.length+' new',s.removed.length&&s.removed.length+' gone',s.changed.length&&s.changed.length+' changed'].filter(Boolean).join(' · ')
   return `<div class="panel diff"><div class="between"><h2>${esc(s.label)}</h2><small>${esc(parts)}</small></div><div class="dcols">${diffGroup(s.added,'add','New',v.newer)}${diffGroup(s.removed,'gone','No longer present',v.newer)}${diffGroup(s.changed,'chg','Changed',v.newer)}</div></div>`}).join('')
  :`<div class="panel">${blank(d.from?'No differences between these two investigations.':'No earlier saved investigation of this actor to compare with.')}</div>`
 return `<div class="between space">${act('nav','← All investigations',7,'link')}<div class="row">${opens.join('')}${act('diffjson','Comparison JSON ↓')}</div></div>
 ${title('What changed',d.sections.length?'Items are matched by identifier or normalized label. Changed means the support label or review status differs.':'',ends)}
 ${d.summary?`<div class="notice"><b>${esc(d.summary)}</b>${d.total?` <small>· ${quantity(d.total,'difference')}</small>`:''}</div>`:''}${body}`
}
// a,b: two History ids, or a='q' and b=<name> for the latest saved record against the live profile.
async function openChanges(a,b,push=true,data=null){
 const live=a==='q'
 archiveView=null;comparePick=null;compareView=null
 nav(7)
 if(push)route({changes:live?['q',b]:[a,b]})
 page.innerHTML=`<div class="between space">${act('nav','← All investigations',7,'link')}</div>`+blank('Comparing investigations…')
 let d
 try{d=data||await api(live?'changes?q='+encodeURIComponent(b):'changes?a='+encodeURIComponent(a)+'&b='+encodeURIComponent(b))}
 catch(e){if(section===7&&!archiveView)page.innerHTML=`<div class="between space">${act('nav','← All investigations',7,'link')}</div><div class="panel">${blank(e.message==='Not Found'?'This server cannot compare investigations yet. Restart Mnemorvus after updating it.':e.message)}</div>`;return}
 const c=cleanDiff(d),to=c.to?.id??(live?null:Math.max(+a,+b))
 let newer=null
 try{newer=live?await api('profile?q='+encodeURIComponent(b)):await api('investigations/'+to)}catch{}
 if(section!==7||archiveView)return
 compareView={d:c,raw:d,newer,live,q:live?b:c.subject}
 if(newer)P=newer
 page.innerHTML=changesView(compareView)
}
// Profile tab: one line about what changed since the last saved investigation.
function sinceSlot(p){
 if(archiveView){
   const s=asObj(p.since),id=p.snapshot?.id
   if(!s||!String(s.summary||'').trim()||s.id==null)return ''
   return `<div class="notice between since"><span>Since investigation #${esc(s.id)}${shortDay(s.captured)?' ('+esc(shortDay(s.captured))+')':''}: ${esc(s.summary)}</span>${id!=null?act('compare','See changes →',s.id+'|'+id,'link'):''}</div>`
 }
 return `<div id="since">${sinceHtml(p)}</div>`
}
function sinceHtml(p){
 const c=liveChanges&&liveChanges.key===norm(p.query||p.name)&&asObj(liveChanges.data)
 if(!c||!(num(c.total)>0)||!asObj(c.from))return ''
 return `<div class="notice between since"><span>Since investigation #${esc(c.from.id)}${shortDay(c.from.captured)?' ('+esc(shortDay(c.from.captured))+')':''}: ${esc(c.summary||quantity(num(c.total),'difference'))}</span>${act('livechanges','See changes →',p.query||p.name,'link')}</div>`
}
function loadSince(p){
 if(archiveView||!p)return
 const key=norm(p.query||p.name)
 if(liveChanges&&liveChanges.key===key)return
 liveChanges={key,data:null}
 api('changes?q='+encodeURIComponent(p.query||p.name)).then(d=>{
   if(!liveChanges||liveChanges.key!==key)return
   liveChanges.data=d
   const el=$('#since');if(el&&P&&norm(P.query||P.name)===key)el.innerHTML=sinceHtml(P)
 }).catch(()=>{})
}
// History list: a stored one-line summary per row and the two-step compare picker.
function historyExtras(r){return r.since&&String(r.since).trim()?`<small class="sinceline" title="${esc(r.since)}">Changes · ${esc(r.since)}</small>`:''}
const readyRow=r=>r&&!['Running','Unavailable'].includes(r.status)
function compareStrip(){
 if(!comparePick)return ''
 return `<div class="notice between comparestrip" role="status"><span>Comparing <b>${esc(comparePick.name)} #${esc(comparePick.id)}</b> with… pick another investigation of the same actor</span>${act('comparecancel','Cancel','','link')}</div>`
}
function compareControl(r){
 if(!readyRow(r))return ''
 const peers=logRows.filter(x=>readyRow(x)&&norm(x.name)===norm(r.name)).length
 if(peers<2)return ''
 if(!comparePick)return act('comparepick','Compare',r.id,'small')
 if(comparePick.id===r.id)return tag('Selected','ok')
 if(norm(comparePick.name)!==norm(r.name))return ''
 return act('comparewith','Compare with #'+comparePick.id,r.id,'small pickme')
}
const rowDim=r=>comparePick&&norm(comparePick.name)!==norm(r.name)?' dim':''
// The most recent earlier ready record of the same actor, for "Compare with previous".
function previousRecord(s,name){
 return logRows.filter(r=>readyRow(r)&&r.id!==s.id&&norm(r.name)===norm(name)&&String(r.started)<String(s.started)).sort((a,b)=>String(b.started).localeCompare(String(a.started)))[0]||null
}

// ---------------------------------------------------------------------------------------------------------
// B2 · Watchlist
let watchData=null
async function loadWatch(){try{const w=await api('watch');watchData=asObj(w)?w:null}catch{watchData=null}return watchData}
const watchItems=()=>asArr(watchData?.items).filter(asObj)
const watchRowOf=p=>watchItems().find(r=>[r.name,r.label].some(n=>norm(n)&&(norm(n)===norm(p.name)||norm(n)===norm(p.query))))||null
function watchButton(p){
 if(archiveView||typeof p.watched!=='boolean')return ''
 return `<span id="watchbtn">${p.watched?act('watchoff','Watching ✓',p.name,'watching'):act('watchon','Watch',p.name)}</span>`
}
function switches(r){
 const q=esc(r.label||r.name)
 return `<label class="switch" ${O.ai?'':'title="Kimi is not configured"'}><input type="checkbox" data-watch="kimi" data-q="${q}" ${r.kimi?'checked':''} ${O.ai?'':'disabled'}> Use Kimi on re-checks (paid)</label>
 <label class="switch" ${O.brave?'':'title="Brave Search is not configured"'}><input type="checkbox" data-watch="brave" data-q="${q}" ${r.brave?'checked':''} ${O.brave?'':'disabled'}> Use Brave searches on re-checks</label>`
}
function watchOptions(p){
 if(archiveView||p.watched!==true)return '<div id="watchopts" hidden></div>'
 const r=watchRowOf(p)
 if(!r){loadWatch().then(()=>{if(P===p&&watchRowOf(p))paintWatch(p)});return '<div id="watchopts" hidden></div>'}
 const last=asObj(r.last)
 return `<div id="watchopts" class="watchopts"><small>${r.checked?'Last re-check '+esc(time(r.checked))+' · '+(last?.error?esc(last.error):last&&num(last.total)>0?esc(last.summary):'No change'):'Re-checked with the next Collect latest'}</small><span class="row">${switches(r)}</span></div>`
}
function paintWatch(p){
 const b=$('#watchbtn'),o=$('#watchopts')
 if(b)b.outerHTML=watchButton(p)
 if(o)o.outerHTML=watchOptions(p)
}
async function setWatch(q,on){
 const w=await api('watch',{q,on})
 watchData=asObj(w)?w:watchData
 if(P&&!archiveView&&sameSubject(q,P)){P.watched=on;paintWatch(P)}
 const el=$('#watchpanel');if(el)el.innerHTML=watchPanelHtml()
 toast(on?'Watching '+q+'. Re-checked with Collect latest.':'Removed '+q+' from the watchlist.')
}
async function watchSwitch(el){
 const k=el.dataset.watch,q=el.dataset.q,val=el.checked
 el.disabled=true
 try{
   const w=await api('watch',{q,on:true,[k]:val})
   watchData=asObj(w)?w:watchData
   toast((k==='kimi'?'Kimi':'Brave searches')+(val?' on':' off')+' for '+q+' re-checks')
 }catch(e){el.checked=!val;toast(e.message)}
 finally{el.disabled=false;if(k==='kimi'&&!O.ai)el.disabled=true;if(k==='brave'&&!O.brave)el.disabled=true}
}
function watchPanelHtml(){
 if(!watchData)return ''
 const items=watchItems(),limit=num(watchData.limit)||10
 const rows=items.map(r=>{
   const last=asObj(r.last)
   const result=!r.checked?'<small class="muted">Not re-checked yet</small>':last?.error?`${tag('Failed','bad')} <small>${esc(last.error)}</small>`:last&&num(last.total)>0?`${tag('Changed','warn')} <small>${esc(last.summary)}</small>${last.history_id!=null?' '+act('record','Open #'+last.history_id+' →',last.history_id,'link subtle'):''}`:`<small class="muted">No change</small>`
   return `<div class="item witem"><div class="between"><span>${act('open',r.label||r.name,r.label||r.name,'link')}</span>${act('unwatch','Remove',r.label||r.name,'link subtle')}</div>
   <div><small>${r.checked?'Checked '+esc(time(r.checked)):'Added '+esc(r.added?time(r.added):'')}</small></div><div>${result}</div><div class="row wsw">${switches(r)}</div></div>`}).join('')
 return `<div class="panel"><div class="between"><h2>Watchlist</h2><small>${items.length} of ${limit}</small></div>${rows||`<p class="muted">No watched actors. Open an actor and select Watch. Watched actors are re-checked when you run Collect latest, at most once every 20 hours, and a re-check that finds changes is saved to History.</p>`}</div>`
}
async function watchPanel(){
 const el=$('#watchpanel');if(!el)return
 await loadWatch()
 const now=$('#watchpanel');if(now)now.innerHTML=watchPanelHtml()
}
function watchLead(){
 const list=asArr(O.watch_changes).filter(w=>asObj(w)&&(w.label||w.summary))
 if(!list.length)return ''
 return `<div class="panel wlead"><h2>Watched actors · what changed</h2>${list.map(w=>`<div class="item between"><div><b>${act('open',w.label,w.label,'link')}</b> <small>${w.checked?esc(time(w.checked)):''}</small><br>${esc(w.summary||quantity(num(w.total),'difference'))}</div>${w.history_id!=null?act('record','Open #'+w.history_id+' →',w.history_id,'link'):''}</div>`).join('')}</div>`
}
function watchOutcome(state){
 const list=asArr(state&&state.watch).filter(asObj)
 if(!list.length)return ''
 const changed=list.filter(w=>num(w.total)>0).length,failed=list.filter(w=>w.error).length
 return `<div>Watchlist: ${changed} of ${list.length} changed${failed?' · '+failed+' failed':''}. ${act('nav','Daily brief →',3,'link')}</div>`
}

// ---------------------------------------------------------------------------------------------------------
// C1 · VirusTotal triage
let triaging=null,triageDone=null,autoOnly=false
const RULE='Approved automatically only when VirusTotal reports 5 or more malicious verdicts and at least one recognized research or official publisher cites the indicator. Indicators seen only in community pulses keep their VirusTotal verdict and stay Pending for you to review. Nothing is rejected automatically.'
const hasVt=list=>list.some(r=>r&&'vt' in r)
function vtCell(r){
 const v=asObj(r.vt)
 if(!v)return '<small class="muted">Not checked</small>'
 const when=dayMonth(v.checked)?' · checked '+esc(dayMonth(v.checked)):''
 if(v.found===false)return `<small>Unknown to VirusTotal${when}</small>`
 const m=num(v.malicious),all=m+num(v.suspicious)+num(v.harmless)+num(v.undetected)
 return `<span class="vt ${m>=5?'hi':m>0?'mid':'lo'}">${m}/${all} malicious</span>${dayMonth(v.checked)?`<small class="vtwhen"><span class="sep"> · </span>checked ${esc(dayMonth(v.checked))}</small>`:''}`
}
const autoTag=r=>r.auto===true&&r.status==='Approved'?' '+tag('Auto-approved','auto'):''
function autoChip(){
 const n=rows.filter(r=>r&&r.auto===true).length
 if(!n){autoOnly=false;return ''}
 return act('autofilter','Auto-approved · '+n,'',autoOnly?'chip picked':'chip')
}
const freshVt=r=>{const v=asObj(r.vt);if(!v||!v.checked)return false;const t=new Date(String(v.checked).slice(0,10)+'T00:00Z');return !isNaN(t)&&Date.now()-t<7*864e5}
function triageScope(){return section===1&&!archiveView&&P?P.name:''}
function triageBar(){
 const t=asObj(O&&O.triage)
 if(archiveView||!t)return ''
 if(triaging){
   const m=/(\d+)\s+of\s+(\d+)/.exec(triaging.stage||''),done=m?+m[1]:0,all=m?+m[2]:0
   return `<div class="xrun" role="status" aria-live="polite"><div class="between"><span><b>${esc(triaging.stage||'VirusTotal · starting')}</b><br><small>${triaging.stopping?'Stopping after the current lookup…':'About 16 seconds per lookup. You can keep browsing.'}</small></span>${triaging.stopping?'':act('triagestop','Stop')}</div>${all?`<progress class="det" max="${all}" value="${Math.min(done,all)}" aria-label="VirusTotal lookups">${done} of ${all}</progress>`:'<div class="indet" aria-hidden="true"><i></i></div>'}</div>`
 }
 const done=triageDone?`<div class="notice ${triageDone.warn?'caution':''}" role="status">${tag(triageDone.head,triageDone.warn?'warn':'ok')} ${esc(triageDone.summary)}${triageDone.stopped&&triageDone.stopped!==triageDone.head&&!triageDone.summary.includes(triageDone.stopped)?' · '+esc(triageDone.stopped):''}</div>`:''
 const left=Math.max(0,num(t.daily||450)-num(t.today))
 const stats=`<small>${num(t.pending)} pending · ${num(t.auto)} auto-approved · ${left} of ${num(t.daily||450)} lookups left today</small>`
 return done+(O.vt?`<div class="row tbar">${act('triage','Check pending with VirusTotal',triageScope())}${stats}</div>`:`<p class="small muted">Add <code>VIRUSTOTAL_API_KEY</code> to <code>.env</code> and restart to check pending indicators with VirusTotal (free tier).</p>`)
}
function paintTriage(){const el=$('#tbar');if(el)el.innerHTML=triageBar()}
function triageConfirm(q){
 const t=asObj(O.triage)||{},daily=num(t.daily||450),left=Math.max(0,daily-num(t.today))
 const eligible=rows.filter(r=>r&&r.status==='Pending'&&!freshVt(r)).length
 const n=Math.min(40,eligible,left),mins=Math.max(1,Math.ceil(n*16/60))
 const reason=!left?'The free-tier daily limit is used up. Try again after midnight UTC.':!eligible?'No pending indicator in this list needs a lookup. Results are reused for 7 days.':''
 modal(`<div class="kicker">VirusTotal</div><h2>Check pending indicators${q?' · '+esc(q):''}</h2>
 ${reason?`<p>${esc(reason)}</p>`:`<p>Up to <b>${quantity(n,'lookup')}</b>, about 16 seconds each, so roughly <b>${quantity(mins,'minute')}</b>. Most-cited indicators go first.</p>`}
 <p>Free-tier daily limit ${daily} lookups · ${left} left today.</p>
 <p>Only indicator values are sent to VirusTotal. Nothing is uploaded.</p>
 <p class="notice">${esc(RULE)} Your own review decisions are never changed.</p>
 <div class="row">${reason?'':act('triagego','Start checks',q,'primary')}${act('close','Cancel')}</div>`)
}
async function startTriage(q){
 if(triaging)return toast('A VirusTotal check is already running.')
 dialog.close()
 const job=await api('triage',q?{q,limit:40}:{limit:40})
 const seed=asObj(job)||{}
 watchTriage({...seed,running:true,job:'triage',stage:seed.stage||'VirusTotal · starting'}).catch(e=>toast(e.message))
}
async function watchTriage(state){
 if(triaging)return
 triaging={stage:String(state.stage||''),stopping:false};triageDone=null
 try{
   for(;;){
     if(state.stage)triaging.stage=String(state.stage)
     $('#status').hidden=false
     $('#status').innerHTML=`<div class="between"><span><span class="spin" aria-hidden="true"></span> ${esc(triaging.stage||'VirusTotal · starting')}. You can continue browsing.</span>${section===2?'':act('nav','Indicators →',2,'link')}</div>`
     paintTriage()
     if(!state.running||state.job!=='triage')break
     await pause(1500)
     state=await api('status')
   }
 }catch(e){triaging=null;paintTriage();throw e}
 triaging=null
 if(state.job!=='triage'){$('#status').hidden=true;return paintTriage()}
 const x=asObj(state.triage)||{}
 const stopped=String(x.stopped||''),error=String(x.error||'')
 const warn=!!(stopped||error)
 triageDone={summary:String(x.summary||(error?'No result · '+error:'VirusTotal check finished')),stopped:stopped||error,warn,
   head:stopped==='Stopped'?'Stopped':stopped==='Daily limit reached'?'Daily limit reached':warn?'Check ended early':'Check finished'}
 const why=triageDone.stopped&&triageDone.stopped!==triageDone.head&&!triageDone.summary.includes(triageDone.stopped)?' · '+esc(triageDone.stopped):''
 $('#status').innerHTML=`<div class="between"><span>${tag(triageDone.head,warn?'warn':'ok')} ${esc(triageDone.summary)}${why}</span>${section===2?'':act('nav','Indicators →',2,'link')}</div>`
 await update()
 huntPack=null
 if(dialog.open)return paintTriage()
 if(section===2){rows=await api('iocs');paintTriage();if($('#irows'))filterRows()}
 else if(section===1&&!archiveView&&tab===3&&!$('.paper')){const keep=triageDone;await investigate(term);triageDone=keep;paintTriage()}
 else paintTriage()
}

// ---------------------------------------------------------------------------------------------------------
// C2 · Hunt pack
let huntPack=null,HP=null,hunting=null,huntDone=null
function cleanPack(h){
 h=asObj(h)||{}
 const q=k=>asArr(h[k]).filter(x=>asObj(x)&&typeof x.kql==='string'&&x.kql.trim()).map(x=>({...x,id:String(x.id||''),title:String(x.title||x.id||'Query'),
   tables:asArr(x.tables).map(String).filter(Boolean),table:String(x.table||asArr(x.tables)[0]||''),count:num(x.count),technique:String(x.technique||''),
   quote:String(x.quote||''),doc:String(x.doc||''),rationale:String(x.rationale||'')}))
 return {indicator:q('indicator'),behaviour:q('behaviour'),drafted:h.drafted||null,generated:String(h.generated||''),subject:String(h.subject||''),
   approved:h.approved==null?null:num(h.approved),pending:num(h.pending),techniques:num(h.techniques),ai:h.ai!==false}
}
const fullPack=h=>!!asObj(h)&&(Array.isArray(h.indicator)||Array.isArray(h.behaviour))
function huntTabLabel(p){
 const h=asObj(p&&p.hunt)
 if(!h)return null
 if(archiveView&&!fullPack(h))return null
 const n=fullPack(h)?cleanPack(h).indicator.length+cleanPack(h).behaviour.length:num(h.indicator)+num(h.behaviour)
 return 'Hunt'+(n?' · '+n:'')
}
function techOf(id){const list=intelOf(P).techniques;const i=list.findIndex(e=>e.id===id);return i<0?null:{i,e:list[i]}}
function huntView(p){
 if(archiveView){HP=cleanPack(p.hunt);return huntBody(p,HP)}
 const key=norm(p.query||p.name)
 if(huntPack&&huntPack.key===key&&huntPack.data){HP=huntPack.data;return huntBody(p,HP)}
 if(huntPack&&huntPack.key===key&&huntPack.error)return `<div class="panel">${blank(huntPack.error)}</div>`
 loadHunt(p)
 return `<div id="huntbox">${blank('Building hunt pack…')}</div>`
}
function loadHunt(p){
 const key=norm(p.query||p.name)
 if(huntPack&&huntPack.key===key&&huntPack.loading)return
 huntPack={key,loading:true}
 api('hunt?q='+encodeURIComponent(p.query||p.name)).then(d=>{huntPack={key,data:cleanPack(d)}}).catch(e=>{huntPack={key,error:e.message}}).then(()=>{
   if(section===1&&!archiveView&&tab===8&&P&&norm(P.query||P.name)===key&&$('#case'))$('#case').innerHTML=huntView(P)
 })
}
function huntCount(h,p){
 const approved=h.approved!=null?h.approved:asArr(p.iocs).filter(r=>r&&r.status==='Approved').length
 return {approved,line:`${quantity(h.indicator.length,'indicator query','indicator queries')} from ${quantity(approved,'approved indicator')} · ${quantity(h.behaviour.length,'behaviour hunt')} (draft)`}
}
function kqlBlock(q){return `<pre class="kql" tabindex="0">${esc(q.kql)}</pre>`}
function indicatorCard(q,i){
 return `<div class="hcard"><div class="between"><h3>${esc(q.title)}</h3><span class="rowtags">${q.table?tag(q.table):''}${q.count?tag(quantity(q.count,'value')):''}</span></div>${kqlBlock(q)}<div class="row">${act('copykql','Copy','i|'+i,'small')}</div></div>`
}
function behaviourCard(p,q,i){
 const t=techOf(q.technique)
 const tech=q.technique?(t?`<button class="link" data-act="intel" data-v="techniques|${t.i}">${esc(q.technique)} · ${esc(t.e.label)}</button>`:esc(q.technique)):''
 return `<div class="hcard"><div class="between"><h3>${esc(q.title)}</h3><span class="rowtags">${tag('Draft · untested','warn')}${q.tables.map(x=>tag(x)).join('')}</span></div>
 ${tech?`<p class="htech">${tech}</p>`:''}${q.rationale?`<p>${esc(q.rationale)}</p>`:''}${q.quote?quoteBlock(p,{quote:q.quote,doc:q.doc}):''}${kqlBlock(q)}<div class="row">${act('copykql','Copy','b|'+i,'small')}</div></div>`
}
function huntBar(p,h){
 if(archiveView)return ''
 const run=hunting&&sameSubject(hunting.subject,p)
 const quoted=intelOf(p).techniques.some(e=>e.support.length)
 const canDraft=O.ai&&h.ai&&quoted
 const label=h.behaviour.length?'Redraft hunts':'Draft hunts with Kimi'
 const btn=run?'<button disabled>Drafting…</button>':canDraft?act('huntdraft',label,p.name,h.behaviour.length?'':'primary'):''
 const bar=run?`<div class="xrun" role="status" aria-live="polite"><b>${esc(hunting.stage||'Kimi · drafting hunts')}</b><br><small>One paid request. You can keep browsing.</small><div class="indet" aria-hidden="true"><i></i></div></div>`:''
 const done=!run&&huntDone&&sameSubject(huntDone.subject,p)?`<div class="notice ${huntDone.error?'caution':''}" role="status">${tag(huntDone.error?'Drafting failed':'Drafting finished',huntDone.error?'warn':'ok')} ${esc(huntDone.summary)}</div>`:''
 const why=!canDraft&&!run?(!O.ai?'Kimi is not configured, so behaviour hunts cannot be drafted.':!quoted?'Behaviour hunts need at least one technique with a supporting quote. Extract tradecraft first.':''):''
 return `<div id="hbar">${bar}${done}${btn||why||h.drafted?`<div class="row">${btn}${h.drafted?`<small>Drafted ${esc(stamp(h.drafted))}</small>`:''}${why?`<small class="muted">${esc(why)}</small>`:''}</div>`:''}</div>`
}
function huntBody(p,h){
 const c=huntCount(h,p),any=h.indicator.length+h.behaviour.length
 const head=`<div class="panel"><div class="between"><h2>Hunt pack</h2>${any?act('kql','Download .kql'):''}</div><p>${esc(c.line)}</p>
 <p class="small muted">Indicator queries are built from approved indicators. Behaviour hunts are model drafts and untested. Review before running.</p>
 ${c.approved?'':`<div class="notice between"><span>No approved indicators yet. Approve indicators in the IOCs tab or run Check pending with VirusTotal.</span>${act('tab','Open IOCs →',3,'link')}</div>`}${huntBar(p,h)}</div>`
 const ind=h.indicator.length?`<div class="panel"><div class="between"><h2>Indicator queries</h2><small>${h.indicator.length}</small></div>${h.indicator.map(indicatorCard).join('')}</div>`:''
 const beh=h.behaviour.length?`<div class="panel"><div class="between"><h2>Behaviour hunts</h2><small>${h.behaviour.length}</small></div>${h.behaviour.map((q,i)=>behaviourCard(p,q,i)).join('')}</div>`:''
 return head+ind+beh
}
function paintHunt(){if(section===1&&tab===8&&P&&$('#hbar')&&HP)$('#hbar').outerHTML=huntBar(P,HP)}
async function copyText(t){
 let ok=false
 try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(t);ok=true}}catch{}
 if(!ok){
   const ta=document.createElement('textarea');ta.value=t;ta.setAttribute('readonly','');ta.className='offscreen'
   document.body.appendChild(ta);ta.select()
   try{ok=document.execCommand('copy')}catch{}
   ta.remove()
 }
 if(!ok)throw Error('Copy failed. Select the query text and copy it manually.')
 toast('Copied')
}
const oneLine=s=>String(s??'').replace(/\s+/g,' ').trim()
function kqlFile(p,h){
 const c=huntCount(h,p),gen=h.generated||new Date().toISOString()
 const out=[`// Mnemorvus hunt pack · ${oneLine(p.name)}`,`// Generated ${oneLine(String(gen).slice(0,16).replace('T',' '))} UTC`,`// ${c.line}`,
  '// Indicator queries are built from approved indicators. Behaviour hunts are model drafts and untested. Review before running.','']
 for(const q of h.indicator)out.push(`// ===== ${oneLine(q.title)} =====`,q.kql.trim(),'')
 for(const q of h.behaviour){
   const t=techOf(q.technique),d=asArr(p.docs).find(x=>x&&x.id===q.doc)
   out.push(`// ===== ${oneLine(q.title)} =====`)
   if(q.technique)out.push(`// Technique: ${oneLine(q.technique)}${t?' · '+oneLine(t.e.label):''}`)
   if(q.quote)out.push(`// Basis: "${oneLine(q.quote)}"${d?' — '+oneLine(d.source):''}`)
   out.push('// Status: DRAFT, untested',q.kql.trim(),'')
 }
 return out.join('\n')
}
async function startHunt(q){
 if(hunting)return toast('Hunts are already being drafted.')
 if(!window.confirm('Send up to 8 quoted techniques for “'+q+'” to Kimi to draft behaviour hunts? This is one paid request. Drafts are checked locally and stay untested.'))return
 const job=await api('hunt',{q})
 const seed=asObj(job)||{}
 watchHunt({...seed,running:true,job:'hunt',subject:seed.subject||q,stage:seed.stage||'Kimi · drafting hunts'}).catch(e=>toast(e.message))
}
async function watchHunt(state){
 if(hunting)return
 hunting={subject:String(state.subject||''),stage:String(state.stage||'')};huntDone=null
 try{
   for(;;){
     if(state.stage)hunting.stage=String(state.stage)
     if(state.subject)hunting.subject=String(state.subject)
     $('#status').hidden=false
     $('#status').innerHTML=`<div class="between"><span><span class="spin" aria-hidden="true"></span> ${esc(hunting.stage||'Kimi · drafting hunts')}${hunting.subject?' · '+esc(hunting.subject):''}. You can continue browsing.</span></div>`
     paintHunt()
     if(!state.running||state.job!=='hunt')break
     await pause(1500)
     state=await api('status')
   }
 }catch(e){hunting=null;paintHunt();throw e}
 const subject=hunting.subject;hunting=null
 if(state.job!=='hunt'){$('#status').hidden=true;return paintHunt()}
 const x=asObj(state.hunt)||{}
 const error=String(x.error||'')
 huntDone={subject,error,summary:String(x.summary||(error?'No result · '+error:'Drafting finished'))}
 $('#status').innerHTML=`<div class="between"><span>${tag(error&&!num(x.kept)?'Drafting failed':'Drafting finished',error&&!num(x.kept)?'warn':'ok')} ${esc(subject)} · ${esc(huntDone.summary)}</span></div>`
 if(!(error&&!num(x.kept)))huntDone.error=''
 huntPack=null
 if(section===1&&!archiveView&&tab===8&&!$('.paper')&&!dialog.open&&sameSubject(subject,P)){const keep=huntDone;await investigate(term);huntDone=keep}
}
// Report section "What to hunt". Empty when the profile carries no full pack with at least one query.
function huntReport(p){
 if(!fullPack(p.hunt))return ''
 const h=cleanPack(p.hunt)
 if(!h.indicator.length&&!h.behaviour.length)return ''
 const cite=id=>{const n=asArr(p.docs).findIndex(d=>d&&d.id===id)+1;return n?` <a href="#e${n}">[E${n}]</a>`:''}
 const name=id=>{const e=intelOf(p).techniques.find(x=>x.id===id);return e?' · '+esc(e.label):''}
 const pub=id=>{const d=asArr(p.docs).find(x=>x&&x.id===id);return d?' — '+esc(d.source):''}
 return `<p>${esc(huntCount(h,p).line)}. Indicator queries are built from approved indicators. Behaviour hunts are model drafts and untested. Review every query before running it.</p>
 ${h.indicator.length?`<h3>Indicator queries</h3>${h.indicator.map(q=>`<div class="hq"><p><b>${esc(q.title)}</b><br><small>${esc(q.table)}${q.count?' · '+quantity(q.count,'value'):''}</small></p><pre class="kql">${esc(q.kql)}</pre></div>`).join('')}`:''}
 ${h.behaviour.length?`<h3>Behaviour hunts ${tag('Draft · untested','warn')}</h3>${h.behaviour.map(q=>`<div class="hq"><p><b>${esc(q.title)}</b><br><small>${q.technique?'<code>'+esc(q.technique)+'</code>'+name(q.technique)+' · ':''}${esc(q.tables.join(', '))}</small></p>${q.rationale?`<p>${esc(q.rationale)}</p>`:''}${q.quote?`<blockquote>“${esc(q.quote)}”${pub(q.doc)}${cite(q.doc)}</blockquote>`:''}<pre class="kql">${esc(q.kql)}</pre></div>`).join('')}`:''}`
}
// One dispatcher entry for every action above. Returns true when handled.
async function action26(a,v){
 switch(a){
 case 'comparepick':{const r=logRows.find(x=>x.id===+v);if(r){comparePick={id:r.id,name:r.name};renderHistory()}return true}
 case 'comparecancel':comparePick=null;renderHistory();return true
 case 'comparewith':{const x=comparePick;if(!x)return true;const a2=Math.min(x.id,+v),b2=Math.max(x.id,+v);await openChanges(a2,b2);return true}
 case 'compare':{const [x,y]=String(v).split('|').map(Number);await openChanges(Math.min(x,y),Math.max(x,y));return true}
 case 'livechanges':{const d=liveChanges&&liveChanges.key===norm(v)?liveChanges.data:null;await openChanges('q',v,true,d);return true}
 case 'diffjson':{if(!compareView)return true;const d=compareView.d,n=String(d.subject||compareView.q||'comparison').replace(/[^a-z0-9_-]/gi,'_');
   download(JSON.stringify(compareView.raw,null,2),'application/json','json','Mnemorvus_'+n+'_changes_'+(d.from?.id??'none')+'_'+(d.to?.id??'live')+'.json');return true}
 case 'watchon':await setWatch(v,true);return true
 case 'watchoff':case 'unwatch':
   if(a==='unwatch'&&!window.confirm('Stop watching '+v+'? Its History records are kept.'))return true
   await setWatch(v,false);return true
 case 'autofilter':autoOnly=!autoOnly;pg=0;filterRows();return true
 case 'triage':triageConfirm(v);return true
 case 'triagego':await startTriage(v);return true
 case 'triagestop':await api('triage/stop',{});if(triaging){triaging.stopping=true;paintTriage()}toast('Stopping after the current lookup…');return true
 case 'huntdraft':await startHunt(v);return true
 case 'copykql':{const [k,i]=String(v).split('|'),q=HP&&(k==='b'?HP.behaviour:HP.indicator)[+i];if(q)await copyText(q.kql);return true}
 case 'kql':if(HP&&P)download(kqlFile(P,HP),'text/plain','kql','Mnemorvus_'+String(P.name).replace(/[^a-z0-9_-]/gi,'_')+'_hunt.kql');return true
 }
 return false
}
// Hand any running background job to its own poller (start-up, and when a collect poll sees another job).
function resumeJob(s){
 if(!s||!s.running)return null
 if(s.job==='extract')return watchExtract(s)
 if(s.job==='triage')return watchTriage(s)
 if(s.job==='hunt')return watchHunt(s)
 return null
}
document.addEventListener('change',e=>{if(e.target&&e.target.dataset&&e.target.dataset.watch)watchSwitch(e.target)})
