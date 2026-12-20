/* A deterministic SVG projection of the current report. No remote layout or analytics. */
const nodeColors={
 'Activity':'#8fbfa1','Impact':'#ca9e8d','Claimed sectors':'#cfb782',
 'Publishers':'#7ba4ed','Indicators':'#b5a8c9','Names':'#adc1c8',
 'Tradecraft':'#c6a6b7','Tracker records':'#d4a54a','References':'#a9b8c9'
}
let activeMap=null
function networkData(p){
 const nodes=new Map(), docs=new Map(p.docs.map(d=>[d.id,d]))
 function add(group,label,kind,ids){
   const key=JSON.stringify([group,label,kind])
   if(!nodes.has(key))nodes.set(key,{group,label,kind,ids:[],index:nodes.size})
   const n=nodes.get(key)
   for(const id of ids)if(docs.has(id)&&!n.ids.includes(id))n.ids.push(id)
 }
 for(const d of p.docs){
   if(d.category==='Claim'){add('Tracker records',d.source,'Unverified listings',[d.id]);continue}
   const role=['Research','Headline'].includes(d.category)&&!d.local?'Publishers':'References'
   add(role,d.source,role==='Publishers'?'Publication source':d.category,[d.id])
 }
 for(const edge of p.edges){
   const k=edge.kind
   if(docs.get(edge.doc)?.source===edge.label&&docs.get(edge.doc)?.category===k)continue
   const group=/sector/i.test(k)?'Claimed sectors':/impact/i.test(k)?'Impact':
     /name|alias/i.test(k)?'Names':/technique|malware|tool/i.test(k)?'Tradecraft':'Activity'
   add(group,edge.label,k,[edge.doc])
 }
 for(const row of p.iocs)if(row.status!=='Rejected')add('Indicators',row.value,row.kind+' · '+row.status,row.sources)
 const all=Array.from(nodes.values()).filter(n=>n.ids.length)
 return {all,groups:Object.keys(nodeColors).filter(g=>all.some(n=>n.group===g))}
}
function graph(p,compact=false,print=false){
 const {all,groups}=networkData(p)
 if(!all.length)return blank('Collect or import evidence to build a relationship map.')
 const mini=compact&&!print
 if(!print)activeMap={p,all,groups,mini,group:'',q:'',page:0,scale:1,dx:0,dy:0}
 const data=print?{p,all,groups,mini,group:'',q:'',page:0,print}:activeMap
 const body=drawMap(data)
 if(print||mini)return `<div class="constellation ${mini?'mini':'snapshot'}">${body}</div>${print?'<small>Branches group evidence by type. Dotted paths link indicators to their sources. The map shows a selection. See the lists below for the complete record.</small>':''}`
 return `<section class="netpanel panel" id="network"><div class="between nethead"><div><h2>Relationship explorer</h2><small>${all.length} nodes across ${groups.length} groups · Select a node to inspect its evidence</small></div>
 <div class="row"><input id="nodequery" placeholder="Find a node…" aria-label="Find a node" autocomplete="off">
 <select id="nodegroup" aria-label="Filter network"><option value="">All groups</option>${groups.map(g=>`<option>${esc(g)}</option>`).join('')}</select>${act('expandmap','Expand')}</div></div>
 <div id="netframe">${body}</div>
 <div id="mapinfo" aria-live="polite">${mapHint()}</div></section>`
}
function mapHint(){
 return '<span class="muted">Drag to pan · Scroll to zoom · Select a group to isolate it · Dotted lines trace indicator sources</span>'
}
function drawMap(m){
 const {all,groups,p,mini,print}=m
 const filtered=all.filter(n=>(!m.group||n.group===m.group)&&[n.label,n.kind,n.group].join(' ').toLowerCase().includes(m.q))
 const shown=groups.filter(g=>filtered.some(n=>n.group===g))
 const batches=[]
 for(let start=0;start<shown.length;start+=6){
   const slice=shown.slice(start,start+6)
   const stacks=slice.map(g=>filtered.filter(n=>n.group===g))
   const count=Math.ceil(Math.max(...stacks.map(a=>a.length))/8)
   for(let j=0;j<count;j++){
     batches.push(stacks.map(a=>a.length>8?a.slice(j*8,j*8+8):a).filter(a=>a.length))
   }
 }
 const subset=batches[m.page]||[]
 const sx=subset.length===1?238:560,sy=305
 const slots={
  1:[[560,173]],2:[[254,283],[866,325]],
  3:[[236,163],[880,170],[560,492]],
  4:[[236,155],[888,172],[864,461],[220,441]],
  5:[[229,159],[218,441],[560,493],[889,166],[900,451]],
  6:[[224,155],[213,449],[560,493],[888,156],[906,445],[560,116]]
 }
 const clip=(s,n)=>s.length<=n?s:s.slice(0,n-1).trimEnd()+'…'
 let paths='',verts='',cross='',ornament=''
 const placed=[]
 function button(kind,v,title,x,y,content,doc){
   const at=`transform="translate(${x} ${y})" class="netnode ${kind}"`
   const html=`<title>${esc(title)}</title>${content}`
   if(print){
     const i=p.docs.findIndex(d=>d.id===doc)
     return `<g ${at}>${i<0?html:`<a href="#e${i+1}">${html}</a>`}</g>`
   }
   return `<g ${at} role="button" tabindex="0" aria-label="${esc(title)}" data-act="${kind}" data-v="${esc(v)}">${html}</g>`
 }
 function curve(x,y,tx,ty,k){
   const bend=k*((ty-y)*.1), rise=k*((x-tx)*.1)
   return `M${x},${y} Q${(x+tx)/2+bend},${(y+ty)/2+rise} ${tx},${ty}`
 }
 // Technical reticle and reference marks only. Every colored point is an archived record or group.
 for(const radius of [95,204,302,426]){
   ornament+=`<circle cx="560" cy="305" r="${radius}" fill="none" stroke="currentColor" stroke-opacity=".11" stroke-dasharray="${radius===204?'3 7':'none'}"/>`
 }
 for(let i=0;i<72;i++)ornament+=`<path transform="rotate(${i*5},560,305)" d="M560 213 v${i%6?4:9}" stroke="currentColor" opacity="${i%6?.23:.56}"/>`
 subset.forEach((leaves,j)=>{
   let [x,y]=slots[subset.length][j]
   const group=leaves[0].group,col=nodeColors[group],total=filtered.filter(n=>n.group===group).length
   const solo=subset.length===1
   if(solo){x=712;y=305}
   const branch=curve(sx,sy,x,y,j%2?1:-1)
   paths+=`<path d="${branch}" stroke="${col}" opacity=".08" stroke-width="7"/><path d="${branch}" stroke="${col}" stroke-width="1.6" opacity=".68"/>`
   const orbits=[
     [[73,-54]],
     [[-92,-49],[91,58]],
     [[-94,-40],[77,-61],[48,71]],
     [[-83,-45],[83,-68],[104,44],[-68,68]],
     [[-105,-32],[10,-78],[117,-26],[76,64],[-72,64]],
     [[-116,-21],[-32,-75],[108,-58],[129,20],[30,73],[-102,59]],
     [[-125,-19],[-66,-72],[60,-72],[127,-26],[127,40],[0,79],[-115,46]],
     [[-133,-25],[-64,-75],[68,-73],[132,-33],[134,26],[55,70],[-67,76],[-135,34]]
   ]
   const mult=solo?2:1
   leaves.forEach((n,l)=>{
     let [a,b]=orbits[leaves.length-1][l]
     a*=mult;b*=mult
     const tx=x+a,ty=y+b,c=curve(x,y,tx,ty,l%2?1:-1)
     placed.push({n,x:tx,y:ty})
     paths+=`<path class="twig" data-n="${n.index}" d="${c}" stroke="${col}" opacity=".53" stroke-width="1.3"/>`
     let label=n.label
     if(n.group==='Indicators'&&label.length>21)label=label.slice(0,7)+'…'+label.slice(-5)
     else label=clip(label,solo?26:leaves.length>5?15:19)
     const r=(mini?7:5.3)+Math.min(3,Math.log2(n.ids.length))
     const t=`<circle r="17" fill="transparent"/><circle class="pulse" r="${r+5}" fill="${col}" opacity=".13"/><circle class="point" r="${r}" fill="${col}" stroke="${col}" stroke-width="1.3"/><circle cx="-1" cy="-1" r="2.3" fill="#eceef0" opacity=".57"/>${mini?'':`<text y="${b<0?-15:25}" class="leaftext">${esc(label)}</text>`}`
     verts+=button('netleaf',n.index,n.kind+' · '+n.label,tx,ty,t,n.ids[0])
   })
   const t=`<circle r="34" fill="${col}" opacity=".045"/><circle r="21" fill="${col}" opacity=".14"/><circle class="pulse" r="15" fill="none" stroke="${col}" opacity=".65"/><circle class="point" r="9" fill="${col}"/><circle cx="-1" cy="-1" r="4.5" fill="#eceef0" opacity=".57"/><text y="${mini?42:35}" class="hubtext" fill="${col}">${esc(group)}${mini?'':' · '+total}</text>`
   verts+=button('nethub',group,group+' · '+total,x,y,t)
 })
 for(const a of placed.filter(v=>v.n.group==='Indicators')){
   for(const b of placed.filter(v=>['Publishers','References'].includes(v.n.group))){
     if(!a.n.ids.some(id=>b.n.ids.includes(id)))continue
     cross+=`<path data-src="${a.n.index}" data-end="${b.n.index}" d="${curve(a.x,a.y,b.x,b.y,1.5)}" stroke="currentColor" stroke-width="1.4" stroke-dasharray="3 6" opacity=".6"/>`
   }
 }
 const center=`<circle r="79" fill="#a8c2f5" opacity=".05"/><circle r="66" stroke="#6e9af4" stroke-opacity=".35" fill="none"/><circle class="core" r="56" stroke="#6e9af4" stroke-width="1.6" fill="#17223e"/><text class="rootlabel" y="-11">SUBJECT</text><text class="rootname" y="17" style="font-size:${p.name.length>9?14:mini?28:22}px">${esc(clip(p.name,12))}</text>`
 const root=button('netroot',p.name,p.name,sx,sy,center)
 const viz=`<svg class="netview" viewBox="0 0 1120 610" role="group" aria-label="Evidence network for ${esc(p.name)}"><g class="netscene"><g class="guides" transform="translate(${sx-560} 0)">${ornament}</g><g fill="none" class="branches">${paths}${cross}</g>${verts}${root}</g></svg>`
 if(mini||print)return viz
 return `<div class="constellation large">${viz}${!filtered.length?'<div class="nomatch">No matching nodes</div>':''}
 <div class="maptools">${act('zoom','−','0.8')}${act('fit','100%')}${act('zoom','+','1.25')}</div></div>
 <div class="netlegend between"><div class="row">${subset.map(a=>`<button class="keyline" data-act="nethub" data-v="${esc(a[0].group)}"><i style="background:${nodeColors[a[0].group]}"></i>${esc(a[0].group)}</button>`).join('')}${m.group||m.q?act('allnodes','Show all','','link'):''}</div>
 <div class="row">${batches.length>1?`${m.page?act('mapstep','←','-1'):''}${m.page+1} / ${batches.length}${m.page+1<batches.length?act('mapstep','→','1'):''}`:''}<small>${placed.length} of ${filtered.length} nodes</small></div></div>`
}
function redrawMap(){
 const m=activeMap
 m.scale=1;m.dx=m.dy=0
 $('#netframe').innerHTML=drawMap(m)
 $('#mapinfo').innerHTML=mapHint()
 $('#nodegroup').value=m.group
 $('#nodequery').value=m.q
}
function zoomMap(factor,x=560,y=305){
 const m=activeMap,old=m.scale
 m.scale=Math.max(.7,Math.min(4,old*factor))
 m.dx=x-(x-m.dx)*m.scale/old
 m.dy=y-(y-m.dy)*m.scale/old
 m.dx=Math.min(1050,Math.max(70-1120*m.scale,m.dx))
 m.dy=Math.min(555,Math.max(55-610*m.scale,m.dy))
 $('#network .netscene').setAttribute('transform',`translate(${m.dx} ${m.dy}) scale(${m.scale})`)
 $('#network [data-act=fit]').textContent=Math.round(m.scale*100)+'%'
}
function networkAction(a,v){
 const m=activeMap
 if(!m)return
 if(a==='netroot')return m.mini?(archiveView?action('tab',1):action('open',m.p.name)):networkAction('allnodes','')
 if(a==='netleaf'){
   const n=m.all.find(n=>n.index===+v)
   if(!n)return
   if(m.mini)return action('source',n.ids[0])
   const records=n.ids.map(id=>m.p.docs.find(d=>d.id===id))
   const selection=`<div class="between"><div>${tag(n.kind)} <b>${esc(n.label)}</b></div>${act('evidencelist','View evidence ('+records.length+')',v)}</div>
   <small>${esc([...new Set(records.map(d=>d.source))].join(' · '))}${n.group==='Tracker records'?' · Listings remain unverified.':''}</small>`
   $('#mapinfo').innerHTML=selection
   if($('#mapinfo').getBoundingClientRect().bottom>innerHeight)$('#mapinfo').scrollIntoView({block:'nearest'})
   const related=new Set(m.all.filter(other=>other.ids.some(id=>n.ids.includes(id))).map(t=>t.index))
   document.querySelectorAll('.netleaf').forEach(g=>{
     g.classList.toggle('chosen',+g.dataset.v===n.index)
     g.classList.toggle('faint',!related.has(+g.dataset.v))
   })
   document.querySelectorAll('.branches path[data-src]').forEach(g=>g.style.opacity=related.has(+g.dataset.src)?'1':'.13')
   return
 }
 if(a==='evidencelist'){
   const n=m.all.find(n=>n.index===+v)
   modal(`<h2>${esc(n.label)}</h2><p>${esc(n.kind)}</p>`+n.ids.map(id=>evidence(m.p.docs.find(d=>d.id===id))).join(''))
   return
 }
 if(a==='nethub'&&m.mini){
   const p=m.p
   return (archiveView?Promise.resolve():action('open',p.query)).then(()=>action('tab',1)).then(()=>networkAction('nethub',v))
 }
 if(a==='zoom')return zoomMap(+v)
 if(a==='fit'){m.dx=m.dy=0;m.scale=1;return zoomMap(1)}
 if(a==='expandmap'){
   const open=$('#network').classList.toggle('wide')
   $('[data-act=expandmap]').textContent=open?'Close':'Expand'
   return
 }
 if(a==='mapstep')m.page+=Number(v)
 else{m.group=a==='nethub'&&m.group!==v?v:'';m.page=0;m.q=''}
 redrawMap()
}
document.addEventListener('input',e=>{
 if(!['nodequery','nodegroup'].includes(e.target.id))return
 activeMap.group=$('#nodegroup').value
 activeMap.q=$('#nodequery').value.toLowerCase()
 activeMap.page=0;redrawMap()
})
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'&&$('#network.wide')&&!dialog.open)networkAction('expandmap')
 if(e.target.matches('.netnode')&&['Enter',' '].includes(e.key)){e.preventDefault();e.target.dispatchEvent(new MouseEvent('click',{bubbles:true}))}
})
function pointer(svg,e){
 return new DOMPoint(e.clientX,e.clientY).matrixTransform(svg.getScreenCTM().inverse())
}
document.addEventListener('wheel',e=>{
 const svg=e.target.closest('#network .netview')
 if(!svg||e.ctrlKey)return
 e.preventDefault()
 const point=pointer(svg,e)
 zoomMap(e.deltaY<0?1.15:1/1.15,point.x,point.y)
},{passive:false})
let pan=null
document.addEventListener('pointerdown',e=>{
 const svg=e.target.closest('#network .netview')
 if(!svg||e.button!==0||e.target.closest('.netnode'))return
 svg.setPointerCapture(e.pointerId)
 pan={svg,at:pointer(svg,e),id:e.pointerId}
})
document.addEventListener('pointermove',e=>{
 if(!pan||pan.id!==e.pointerId||!pan.svg.isConnected)return
 const pt=pointer(pan.svg,e)
 activeMap.dx+=pt.x-pan.at.x;activeMap.dy+=pt.y-pan.at.y
 pan.at=pt;zoomMap(1)
})
for(const type of ['pointerup','pointercancel','lostpointercapture'])document.addEventListener(type,()=>pan=null)
