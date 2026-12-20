// Views shared by the investigation and the standalone report.
function refs(p,ids,print){
 const list=ids.slice(0,6).map(id=>{
   const n=p.docs.findIndex(d=>d.id===id)+1
   return print?`<a href="#e${n}">[E${n}]</a>`:act('source','[E'+n+']',id,'link')
 }).join(' ')
 return list+(ids.length>6?' +'+(ids.length-6)+' more':'')
}
function summaryStats(p){
 if(!p.counts)return ''
 const c=p.counts
 return metrics([['Research publishers',c.publishers],['Source groups',c.groups],['IOCs in 2+ publications',c.overlap],['Checks to review',p.checks.length]])
}
function timelineView(p,print=false){
 if(!p.timeline)return ''
 return `<p class="muted">Newest first. Activity dates come from report text. Extracted activity is quoted from a stored report. Tracker dates mark observations. Undated evidence stays in the source list.</p>
 ${p.timeline.map(t=>`<div class="event"><div>${date(t.date)}</div><div>${tag(t.label,t.label==='Reported activity'?'ok':t.label==='Tracker observation'?'warn':t.label==='Extracted activity'?'xa':'')} <p>${esc(t.text)} ${refs(p,t.docs,print)}</p></div></div>`).join('')||blank('No dated evidence yet.')}`
}
function checksView(p,print=false,report=false){
 if(!p.counts)return ''
 let groups=new Map()
 for(let d of p.docs){
   if(d.category==='Claim'||d.category==='Feed')continue
   if(!groups.has(d.cluster))groups.set(d.cluster,[])
   groups.get(d.cluster).push(d)
 }
 return `${summaryStats(p)}
 <p class="muted">Research counts exclude passing mentions and local files. Shared publishers, upstream reports, links or identical summaries can group records together. Separate groups do not prove independent confirmation.</p>
 ${p.checks.map(x=>`<div class="notice caution"><b>${esc(x.label)}</b><br>${esc(x.text)} ${refs(p,x.docs,print)}</div>`).join('')||'<div class="notice">No automatic flags. Review dates, scope and the original evidence before drawing conclusions.</div>'}
 ${!report&&Object.keys(p.counts.trackers).length?`<h3>Tracker records</h3>${Object.entries(p.counts.trackers).map(([k,v])=>tag(k+' · '+v)).join(' ')}<p>${p.counts.repeated} names appeared more than once. Counts can overlap across trackers.</p>`:''}
 ${p.totals.length?`<h3>Numbers in reporting</h3><p class="muted">Compare the wording and time window for each figure. These numbers can overlap.</p>
 <div class="scroll"><table><thead><tr><th>Figure</th><th>Period</th><th>Source wording</th></tr></thead><tbody>${p.totals.map(t=>`<tr><td><b>${t.count}</b> ${esc(t.scope)}</td><td>${esc(t.period||'Unspecified')}</td><td>${esc(t.text)} ${refs(p,[t.doc],print)}</td></tr>`).join('')}</tbody></table></div>`:''}
 ${!report&&p.cves.length?`<h3>CVE references</h3><p>${p.kev_date?'CISA KEV snapshot from '+date(p.kev_date)+'.':'Collect latest to refresh CISA KEV.'} Catalog inclusion alone cannot attribute exploitation to this actor.</p>
 ${p.cves.map(c=>`<div class="item">${tag(c.value)} ${c.kev?tag('In KEV','warn')+' '+esc(c.kev.vulnerabilityName)+' · added '+date(c.kev.dateAdded):p.kev_date?'No local match':'Unchecked'} ${refs(p,c.docs,print)}</div>`).join('')}`:''}
 ${print?'':`<h3>Evidence groups</h3>${Array.from(groups.values()).map(ds=>`<div class="item"><b>${esc([...new Set(ds.map(d=>d.source))].join(' · '))}</b> ${refs(p,ds.map(d=>d.id),false)}<p>${esc([...new Set(ds.map(d=>d.role+' — '+d.basis))].join('. '))}</p></div>`).join('')}`}`
}
function pdfForm(){
 return `<details><summary>Import a local PDF</summary><p class="muted">Text PDFs up to 12 MB. Reads the first 80 pages. The title helps associate indicators with an actor. Only enter an actor-specific title for a dedicated report. Local PDF text stays out of Kimi.</p>
 <form id="pdf"><input name="file" type="file" accept="application/pdf,.pdf" required aria-label="PDF">
 <input name="title" maxlength="200" placeholder="Report title (optional)" aria-label="Report title">
 <input type="date" name="published" aria-label="Publication date"><button>Read PDF</button></form><p id="pdfstatus"></p></details>`
}
// v2.6 · labels for documents read from the Internet Archive or imported as a saved page.
const ARCHIVE_NOTE='Read from the Internet Archive because the publisher refused the request. The page may have changed since.'
function copyTags(d){
 if(!d)return ''
 const day=typeof d.archived==='string'&&/^\d{4}-\d\d-\d\d/.test(d.archived)?' · '+date(d.archived):''
 return (d.archived?tag('Archived copy'+day,'warn')+' ':'')+(d.imported?tag('Imported page')+' ':'')
}
// Shared upload path for local files: token header, busy state on the form, server error text.
async function sendFile(form,url,options,el,busy){
 const button=form&&form.querySelector('button')
 if(button)button.disabled=true
 el.textContent=busy
 try{
   const r=await fetch(url,{method:'POST',...options,headers:{...(options.headers||{}),'X-Local-Token':O.token}})
   let body={}
   try{body=await r.json()}catch{}
   if(!r.ok){el.textContent=typeof body.detail==='string'?body.detail:'Request failed. Reload the app.';return null}
   return body
 }catch(e){el.textContent=e.message||'Request failed. Reload the app.';return null}
 finally{if(button&&button.isConnected)button.disabled=false}
}
async function readPdf(data,form){
 const file=data.get('file')
 if(file.size>12582912)throw Error('Choose a PDF up to 12 MB.')
 const params=new URLSearchParams({title:data.get('title'),published:data.get('published')})
 const body=await sendFile(form,'/api/pdf?'+params,{headers:{'Content-Type':'application/pdf'},body:file},$('#pdfstatus'),'Reading text and page references…')
 if(!body)return
 await update()
 if(section===1)await investigate(term)
 const message=body.title+' · '+body.pages+' pages read · '+body.count+' candidate entries'+(body.partial?' · truncated at page limit':'')
 if($('#pdfstatus')){$('#pdfstatus').closest('details').open=true;$('#pdfstatus').textContent=message}
 toast(message)
}
function pageForm(){
 return `<details><summary>Import a saved page</summary><p class="muted">For public pages the app could not read by itself, for example when the publisher refused the request.<br>In your browser choose Save page as → Webpage, HTML only. Saved pages up to 5 MB.</p>
 <form id="savedpage"><input name="url" type="url" required maxlength="2000" pattern="https://.+" placeholder="https://…" aria-label="Public address of the page" title="Public address of the page (https)">
 <input name="file" type="file" accept=".html,.htm,text/html" required aria-label="Saved page"><button>Import saved page</button></form><p id="pagestatus" class="small"></p></details>`
}
async function readPage(data,form){
 const file=data.get('file'),url=String(data.get('url')||'').trim()
 const el=$('#pagestatus')
 if(!/^https:\/\//i.test(url)){el.textContent='Enter the page\'s public https address.';return}
 if(!file||!/\.html?$/i.test(file.name||'')){el.textContent='Choose a saved .html or .htm page.';return}
 if(file.size>5242880){el.textContent='Choose a saved page up to 5 MB.';return}
 const body=await sendFile(form,'/api/page',{body:data},el,'Reading the saved page…')
 if(!body){toast($('#pagestatus')?.textContent||'Import failed.');return}
 await update()
 if(section===1)await investigate(term)
 const message='Imported: '+(body.title||url)+' · '+(body.source||'Unknown source')+' · '+quantity(+body.passages||0,'passage')
 if($('#pagestatus')){$('#pagestatus').closest('details').open=true;$('#pagestatus').textContent=message}
 toast(message)
}
function extraLookups(r,i){
 const mode={'SHA-256':'bazaar','SHA-1':'bazaar',MD5:'bazaar',IPv4:'noise',Domain:'urlscan'}[r.kind]
 const name={bazaar:'MalwareBazaar',noise:'GreyNoise',urlscan:'urlscan.io search'}[mode]
 return `<p>${r.publishers} research publishers · ${r.groups} source groups · ${r.sources.length} evidence records</p>`+
 (O.lookups[mode]?act('enrich','Send value to '+name,mode+'|'+i):'')
}
async function kevView(q=''){
 const data=await api('kev?q='+encodeURIComponent(q))
 const target=$('#kevrows')
 if(!target)return
 target.innerHTML=`<p>${data.checked?'Updated '+date(data.checked)+' · '+data.count+' matches · showing up to 40 most recent':'Collect latest to download the CISA catalog.'}</p>${data.rows.map(r=>`<div class="item">${tag(r.value)} · ${date(r.dateAdded)}<h3>${esc(r.vulnerabilityName)}</h3>${esc(r.requiredAction)}<br><small>Known ransomware use · ${esc(r.knownRansomwareCampaignUse)}</small></div>`).join('')}`
}

function braveSetup(){
 return `<h2>Brave Search</h2><p>Add your key to <code>.env</code> beside <code>server.py</code>. Replace the placeholder with your private key.</p>
 <pre>BRAVE_SEARCH_API_KEY=your_key_here</pre><p>Restart the server, then select <b>Brave Search</b> in an investigation. <b>Find research</b> also runs one Brave query when configured.</p>
 <small>Online investigations send the name, eligible aliases and research keywords to Brave. The reader checks eligible public reports. No key is stored in the browser.</small>`
}
function braveResults(row){
 const matches=row.matches||[]
 return `<div class="braveresult"><strong>Brave Search</strong> · ${esc(row.status)} · ${matches.length} eligible link${matches.length===1?'':'s'}
 ${matches.length?`<details><summary>See publisher matches</summary>${matches.map(r=>`<p>${tag(r.source)} ${links(r.url,r.title)}</p>`).join('')}<small>Search matches can include previously collected pages. Open Evidence for the archived content.</small></details>`:''}</div>`
}
function servicePanel(){
 const integrations=[
 ['Brave Search','BRAVE_SEARCH_API_KEY','Online investigations and one-off searches'],
 ['Kimi','KIMI_API_KEY',O.ai?'On-demand analytical drafts':'Also set AI_PROVIDER=kimi to enable drafts'],
 ['AlienVault OTX','OTX_API_KEY','Actor pulses and indicators'],
 ['abuse.ch','ABUSECH_AUTH_KEY','ThreatFox, URLhaus and MalwareBazaar'],
 ['VirusTotal','VIRUSTOTAL_API_KEY','IP, domain and hash lookups'],
 ['GreyNoise','GREYNOISE_API_KEY','IPv4 context'],
 ['urlscan.io','URLSCAN_API_KEY','Search existing domain scans'],
 ['ransomware.live','RANSOMWARE_LIVE_API_KEY','Public RSS is used without a key'],
 ['Telegram','TELEGRAM_API_ID TELEGRAM_API_HASH TELEGRAM_CHANNELS','Separate authorized channel reader and local login']
 ]
 return `<div class="panel"><div class="between"><h2>Optional connections</h2>${O.brave?tag('Brave key detected','ok'):act('brave','Set up Brave')}</div>
 <p class="muted">Public feeds, ATT&amp;CK, KEV, Malpedia, Feodo Tracker, RansomLook, local PDFs and the graph work without keys. Settings below show local configuration only. Service responses appear in collection history.</p>
 <div class="scroll"><table><thead><tr><th>Provider</th><th>Configuration</th><th>Variable in .env</th><th>Use</th></tr></thead>
 <tbody>${integrations.map(([name,keys,use])=>`<tr><td>${esc(name)}</td><td>${keys.split(' ').every(k=>O.key_status[k])?tag('Configured','ok'):tag('Optional')}</td><td><code>${keys.split(' ').join('<br>')}</code></td><td>${esc(use)}</td></tr>`).join('')}</tbody></table></div>
 <small>Restart the app after editing .env. Only the presence of settings is shown.</small></div>`
}
