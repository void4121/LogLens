"use strict";
/* "How it spread" on the Graph tab: the likely way in, then every account, with arrows that say what an account shares
   with an earlier one. A box opens its events. `src/spread.rs` finds the events, and the way in is what Trace back finds
   as the start for the first account. */
(root=>{
const inNode=typeof module!=="undefined"&&module.exports;
const {reviewOf}=inNode?require("./findings.js"):root;
const MINUTE=6e4,HOUR=36e5,DAY=864e5,MAX_ROWS=60,LEVELS=["critical","high","medium","low"];

/* Dismissed findings are left out here too. Low ones only count once the analyst kept them, like in Trace back. */
function countedSigns(signs,reviews){
 return signs.map(sign=>{
  const {state}=reviewOf(reviews,{id:sign.id,events:sign.events},sign);
  return state=="kept"||state=="open"&&sign.level!="low"
 })
}
/* The accounts, the first one where something happened on top, and then those that only got a message or a failed try. `via` is the earlier account that shares an address or indicator. */
function spreadRows(answer,reviews,indicators){
 const counted=countedSigns(answer.signs,reviews),rows=new Map();
 for(const mark of answer.marks){
  const signs=mark.signs.filter(index=>counted[index]).map(index=>answer.signs[index]),found=mark.indicators.map(index=>indicators[index].value);
  if(!signs.length&&!found.length)continue;
  if(!rows.has(mark.account))rows.set(mark.account,{account:mark.account,marks:[]});
  rows.get(mark.account).marks.push({...mark,signs,found})
 }
 const all=[...rows.values()];
 for(const row of all){
  row.marks.sort((a,b)=>a.first-b.first);
  const reached=row.marks.find(mark=>!mark.passive);row.reached=!!reached;row.first=(reached||row.marks[0]).first
 }
 const shown=all.sort((a,b)=>b.reached-a.reached||a.first-b.first||a.account.localeCompare(b.account)).slice(0,MAX_ROWS);
 const shared=mark=>mark.passive?[]:[...new Set([...mark.found,...mark.few&&mark.ip?[mark.ip]:[]])],start=new Map();
 for(const row of shown)for(const mark of row.marks)for(const value of shared(mark))if(!start.has(value)||start.get(value).mark.first>mark.first)start.set(value,{row,mark});
 // Only to an account above, so that the arrows never go in a circle.
 const above=new Set();
 for(const row of shown){
  row.via=null;
  for(const mark of row.marks){
   const value=shared(mark).find(value=>above.has(start.get(value).row));
   if(value){const from=start.get(value);row.via={value,account:from.row.account,from:from.mark,to:mark};break}
  }
  above.add(row)
 }
 return{rows:shown,hidden:all.length-shown.length}
}
const lengthOf=time=>{
 const [size,unit]=time>=DAY?[DAY,"day"]:time>=HOUR?[HOUR,"hour"]:[MINUTE,"min"],count=Math.max(1,Math.round(time/size));
 return`${count} ${unit}${count==1||unit=="min"?"":"s"}`
};
/* What happened, in plain words. Names that aren't known here are shown as the log writes them, or as the finding's title. */
const PLAIN=[
 [/^message delivered$|^delivered$|^receive$/i,"Got a message"],[/^message blocked$/i,"A message to them was blocked"],
 [/^click permitted$|^link click$/i,"Opened a link"],[/^click blocked$/i,"Opened a link, and it was blocked"],
 [/(sign-?in|log-?in|logon|logged ?in).*(error|fail|denied)|(fail|denied).*(sign-?in|log-?in|logon)/i,"Failed sign-in"],
 [/^sign-in succeeded$|^userloggedin$|^successful login$|(log-?in|sign-?in)[ _-]success/i,"Signed in"],
 [/^mailitemsaccessed$/i,"Mail was read"],[/^send(as|onbehalf)?$/i,"Mail was sent"],
 [/^filedownloaded$|^download$/i,"Files were downloaded"],[/^file(accessed|previewed)$/i,"Files were opened"]
];
function stepOf(mark){
 const signs=[...mark.signs].sort((a,b)=>LEVELS.indexOf(a.level)-LEVELS.indexOf(b.level)),plain=PLAIN.find(([name])=>name.test(mark.event||""))?.[1];
 // An address is marked where it is written, and a link already names its site.
 const found=mark.found.filter(value=>value!=mark.ip&&!mark.found.some(other=>other!=value&&/^https?:/i.test(other)&&other.includes(value)));
 const title=plain||signs[0]?.title||mark.event||"Event";
 return{mark,title,name:title==mark.event?"":mark.event,from:mark.ip?`from ${mark.ip}${mark.found.includes(mark.ip)?" (IOC)":""}`:"",
  tags:[...signs.map(sign=>({kind:"by-finding",text:sign.title==title?"Finding":`Finding: ${sign.title}`})),...found.map(value=>({kind:"by-ioc",text:`IOC: ${/^[0-9a-f]{32,}$/i.test(value)?value.slice(0,12)+"…":value}`}))]}
}
const SHARED={ip:"address",domain:"site",url:"link",hash:"file",user:"sender"};
const shortName=account=>account?account.split("@")[0]:"an account the log doesn't name";
/* The rows as a story: first the accounts that share something, then those with a finding of their own, then those that were only tried. */
function spreadStory(rows,indicators){
 const reached=rows.filter(row=>row.reached),sources=new Set(reached.filter(row=>row.via).map(row=>row.via.account)),linked=reached.filter(row=>row.via||sources.has(row.account));
 const chain=linked.length?linked:reached,apart=linked.length?reached.filter(row=>!linked.includes(row)):[];
 const sharedKind=row=>row.via?SHARED[indicators.find(({value})=>value==row.via.value)?.kind||"ip"]||"value":"";
 const how=(row,index)=>{
  if(row.via){
   const time=row.via.to.first-row.via.from.first;
   return`${time<MINUTE?"Less than a minute":lengthOf(time)} after ${shortName(row.via.account)}, with the same ${sharedKind(row)}: ${row.via.value}`
  }
  return index?"Shares no address or IOC with the accounts above":"The first account with signs of the attack"
 };
 return{chain:chain.map((row,index)=>({row,how:how(row,index),shares:sharedKind(row),steps:row.marks.map(stepOf)})),apart:apart.map(row=>({row,how:"Has a finding, but shares no address or IOC with the others",steps:row.marks.map(stepOf)})),tried:rows.filter(row=>!row.reached).map(row=>({row,steps:row.marks.map(stepOf)}))}
}
/* How the attacker got in, from the start that Trace back found. Only some starts are a way in. For the others, `known` is
   false, because an attacker who signs in or runs a program has got in before that. */
const WAYS={message:["Message","a message to"],click:["Opened link or file","a link or file opened by"],guessing:["Password guessing","password guessing, first against"],entry:["Break-in attempt","break-in attempts, first on"]};
function wayIn(trace){
 const start=trace?.start,way=WAYS[start?.kind];
 return{known:!!way,title:way?.[0]||"",through:way?.[1]||"",event:start?.event||null,text:(start?.text||"No start was found for the first account.").replace("the steps below show","the other boxes show").replace("The steps below show","The other boxes show"),gaps:trace?.gaps||[]}
}
/* Where each box goes: the way in on the left, and every account to the right of the one it is linked to. */
function placeBoxes(entries){
 const boxes=entries.map((entry,index)=>({entry,index,column:1,line:0,parent:null})),byName=new Map(boxes.map(box=>[box.entry.row.account,box]));
 for(const box of boxes)if(box.entry.row.via)box.parent=byName.get(box.entry.row.via.account)||null;
 let next=0;
 const place=(box,column)=>{
  box.column=column;const children=boxes.filter(other=>other.parent==box);
  if(!children.length)box.line=next++;else{children.forEach(child=>place(child,column+1));box.line=children[0].line}
 };
 boxes.filter(box=>!box.parent).forEach(box=>place(box,1));
 return{boxes,lines:next,columns:Math.max(0,...boxes.map(({column})=>column))+1}
}
const tested={countedSigns,spreadRows,spreadStory,stepOf,wayIn,placeBoxes};
if(inNode){module.exports=tested;return}

/* ---------- the page ---------- */
const SHOWN=5;
let current=null;
const nameOf=account=>account||"No account in the log";
const count=(number,one,many)=>`${number.toLocaleString("en-US")} ${number==1?one:many}`;
const day=time=>{const {year,month,day}=displayClock(time);return`${year}-${month}-${day}`},clock=time=>{const {hour,minute}=displayClock(time);return`${hour}:${minute}`};
const zone=time=>fmtInDisplayZone(time).slice(fmt(time).length+1);
/* The answer in a sentence or two, above the graph. */
function headline({chain,tried},way){
 if(!chain.length)return tried.length?"Nothing succeeded on any account in these logs. The accounts below only got a message or had a failed try.":"";
 const when=time=>`${day(time)} at ${clock(time)} ${zone(time)}`,event=way.event;
 const start=way.known?`The attack probably came in through ${way.through} ${shortName(event.actor)} on ${when(event.ts)}.`:`These logs don't show how the attacker got in.${event?` The earliest sign is on ${shortName(event.actor)}, on ${when(event.ts)}.`:""}`;
 const named=chain.slice(0,3).map(({row})=>`${shortName(row.account)} at ${clock(row.first)}`),more=chain.length-named.length;
 if(more)named.push(`${more} more`);
 return`${start} After that, ${count(chain.length,"account shows","accounts show")} signs of it: ${named.length>1?`${named.slice(0,-1).join(", ")} and ${named.at(-1)}`:named[0]}.`
}
function notesOf(answer,hidden){
 return[hidden?`${count(hidden,"more account is","more accounts are")} not shown.`:"",answer.left_out?"Only the first events are shown.":"",answer.unplaced?`${count(answer.unplaced,"event is","events are")} left out because the time is not certain.`:"",answer.unchecked.length?`Could not read: ${answer.unchecked.join(", ")}.`:""].filter(Boolean).join(" ")
}
/* The day is only written when it changes. */
function stepsHtml(steps){
 let date="";
 return steps.map(({mark,title,name,from,tags})=>{
  const today=day(mark.first),heading=today==date?"":`<li class="spread-day">${today}</li>`;date=today;
  return`${heading}<li class="spread-step${mark.passive?" passive":""}"><time title="${esc(fmtInDisplayZone(mark.first))}">${clock(mark.first)}</time><div><b>${esc(title)}</b>${mark.count>1?` <span class="sub">${mark.count.toLocaleString("en-US")} times, until ${clock(mark.last)}</span>`:""}<div class="sub">${esc([name,from].filter(Boolean).join(" "))}</div>${tags.map(tag=>`<span class="spread-tag ${tag.kind}">${esc(tag.text)}</span>`).join(" ")}</div><a href="${esc(`#/case/${encodeURIComponent(CID)}/logs?repo=${encodeURIComponent(mark.repo)}&event=${mark.id}`)}">Open in Logs</a></li>`
 }).join("")
}
function cardHtml({row,how,steps},number){
 return`<article class="guide-card spread-card"><header>${number?`<span class="spread-number">${number}</span>`:""}<div><h3>${esc(nameOf(row.account))}</h3>${how?`<div class="sub">${esc(how)}</div>`:""}</div>${row.account?`<a href="${esc(traceAddress(CID,"user",row.account))}">Trace back</a>`:""}</header>
 <ol>${stepsHtml(steps.slice(0,SHOWN))}</ol>${steps.length>SHOWN?`<details><summary>${count(steps.length-SHOWN,"more step","more steps")}</summary><ol>${stepsHtml(steps.slice(SHOWN))}</ol></details>`:""}</article>`
}
/* ---------- the graph ---------- */
const BOX=236,GAP=210,TALL=118,STEP=142,EDGE=8;
const measure=root.document.createElement("canvas").getContext("2d");
const fitText=(text,width,size,weight="")=>{measure.font=`${weight} ${size}px Segoe UI,sans-serif`;let end=text.length;while(end&&measure.measureText(text.slice(0,end)+(end<text.length?"…":"")).width>width)end--;return text.slice(0,end)+(end<text.length?"…":"")};
/* Colors are written out, because the report picture is made from this SVG without the page's styles. */
function graphSvg({story,way},selected){
 const css=name=>getComputedStyle(root.document.documentElement).getPropertyValue(name).trim(),fg=css("--tx"),mut=css("--mut"),line=css("--line"),pan=css("--pan"),bad=css("--bad"),acc=css("--acc"),bg=css("--bg");
 const entries=[...story.chain,...story.apart],{boxes,lines,columns}=placeBoxes(entries),width=EDGE*2+columns*BOX+(columns-1)*GAP,height=EDGE*2+(lines-1)*STEP+TALL;
 const text=(value,x,y,size,color,weight="",room=BOX-24)=>`<text x="${x}" y="${y}" font-size="${size}" fill="${color}"${weight?` font-weight="${weight}"`:""}>${esc(fitText(value,room,size,weight))}</text>`;
 const left=column=>EDGE+column*(BOX+GAP),top=row=>EDGE+row*STEP;
 const arrow=(from,to,first,second)=>{
  const x0=left(from.column)+BOX,y0=top(from.line)+TALL/2,x1=left(to.column),y1=top(to.line)+TALL/2,bend=x0+18;
  return`<path d="M${x0} ${y0}H${bend}V${y1}H${x1-9}" fill="none" stroke="${mut}" stroke-width="2"/><path d="M${x1-1} ${y1}l-10 -5v10z" fill="${mut}"/>${text(first,bend+8,y1-9,13,fg,600,GAP-42)}${second?text(second,bend+8,y1+20,13,mut,"",GAP-42):""}`
 };
 const box=(key,label,column,row,color,dashed,inside)=>`<g data-spread-box="${key}" role="button" tabindex="0" aria-pressed="${key==selected}" aria-label="${esc(label)}" style="cursor:pointer"><title>${esc(label)}</title><rect x="${left(column)}" y="${top(row)}" width="${BOX}" height="${TALL}" rx="10" fill="${pan}" stroke="${key==selected?acc:color}" stroke-width="${key==selected?3:1.5}"${dashed?' stroke-dasharray="6 5"':""}/>${inside(left(column)+12,top(row))}</g>`;
 const {event}=way,first=boxes[0],gap=event?first.entry.row.first-event.ts:0,start={column:0,line:first.line};
 const rootTitle=way.known?way.title:event?stepOf({...event,signs:[],found:[]}).title:"No start found";
 const marks=boxes.map(item=>{
  const {row,steps}=item.entry,done=[];
  for(const step of steps)if(!step.mark.passive&&!done.some(({title})=>title==step.title))done.push(step);
  const x3=done.length-3;
  return box(item.index,nameOf(row.account),item.column,item.line,line,!item.parent&&item!=first,(x,y)=>
   `<circle cx="${x+10}" cy="${y+22}" r="11" fill="${acc}"/><text x="${x+10}" y="${y+26.5}" font-size="13" font-weight="700" fill="${bg}" text-anchor="middle">${item.index+1}</text>${text(shortName(row.account),x+28,y+27,15,fg,600,BOX-52)}`+
   done.slice(0,3).map(({mark,title},index)=>text(`${clock(mark.first)}  ${title}`,x,y+52+index*19,13,fg)).join("")+
   (x3>0?text(`and ${x3} more`,x,y+110,12,mut):""))
 }).join("");
 const links=boxes.filter(item=>item.parent).map(item=>{const {via}=item.entry.row;return arrow(item.parent,item,`Same ${item.entry.shares}${via.to.first-via.from.first<MINUTE?"":`, ${lengthOf(via.to.first-via.from.first)} later`}`,via.value)}).join("");
 const alone=boxes.filter(item=>!item.parent&&item!=first).map(item=>text("Not linked",left(1)-86,top(item.line)+TALL/2+4,13,mut,"",80)).join("");
 return{width,height,svg:`<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" font-family="Segoe UI,system-ui,sans-serif" role="group" aria-label="How the attack spread">${
  arrow(start,first,gap>=MINUTE?`${lengthOf(gap)} later`:event&&nameOf(event.actor).toLowerCase()==first.entry.row.account?"Same account":"Then","")}${links}${alone}${
  box("start",way.known?"Likely way in":"Way in not shown",0,first.line,bad,!way.known,(x,y)=>text(way.known?"LIKELY WAY IN":"WAY IN NOT IN THESE LOGS",x,y+24,12,bad,700)+text(way.known?rootTitle:`Earliest sign: ${rootTitle}`,x,y+50,way.known?17:14,fg,600)+(event?text(`${day(event.ts)} ${clock(event.ts)}`,x,y+74,13,fg)+text(shortName(event.actor),x,y+94,13,mut):""))}${marks}</svg>`}
}
function startHtml({way}){
 const {event}=way;
 return`<article class="guide-card spread-card"><header><div><h3>${way.known?"Likely way in":"The way in is not in these logs"}</h3></div></header><p>${esc(way.text)}</p>
 ${event?`<ol>${stepsHtml([{...stepOf({...event,signs:[],found:[]}),mark:{...event,first:event.ts,last:event.ts,count:1,repo:way.repos[event.repo]}}].map(step=>({...step,from:event.ip?`from ${event.ip}`:"",name:step.name||event.event})))}</ol>`:""}
 ${way.gaps.length?`<div class="guide-unconfirmed"><b>What these logs can't show</b><ul>${way.gaps.map(gap=>`<li>${esc(gap)}</li>`).join("")}</ul></div>`:""}</article>`
}
const boxHtml=(state,key)=>key=="start"?startHtml(state):cardHtml([...state.story.chain,...state.story.apart][key],+key+1);
function storyHtml(state){
 const {story,answer,hidden,way}=state;
 if(!answer.events)return'<div class="empty">No logs in this case yet. Import some on the Logs tab.</div>';
 const {chain,tried}=story,notes=notesOf(answer,hidden);
 if(!chain.length&&!tried.length)return`<div class="empty">No finding or IOC shows in these logs yet. Add an IOC, or check the Findings tab.${notes?`<p>${esc(notes)}</p>`:""}</div>`;
 return`<div class="spread-story"><p class="spread-headline">${esc(headline(story,way))}</p>${notes?`<p class="sub">${esc(notes)}</p>`:""}
 ${chain.length?`<p class="sub">This covers the whole case. Trace back follows one account or address. Click a box to see its events.</p><div id="spread-graph"></div><div id="spread-box"></div>`:""}
 ${tried.length?`<details class="guide-card spread-tried" ${chain.length?"":"open"}><summary>${count(tried.length,"account","accounts")} only got a message or had a failed try</summary>${tried.map(({row,steps})=>`<details><summary><b>${esc(nameOf(row.account))}</b> <span class="sub">${esc([...new Set(steps.map(({title})=>title))].join(", "))}</span></summary><ol>${stepsHtml(steps)}</ol></details>`).join("")}</details>`:""}</div>`
}
/* Shows one box as chosen, with its events under the graph. */
function choose(box,key,focus){
 const graph=box.querySelector("#spread-graph");if(!graph)return;
 const {scrollLeft}=graph;graph.innerHTML=graphSvg(current,key).svg;graph.scrollLeft=scrollLeft;
 const details=box.querySelector("#spread-box");details.innerHTML=boxHtml(current,key);
 graph.querySelectorAll("[data-spread-box]").forEach(item=>{
  item.onclick=()=>choose(box,item.dataset.spreadBox,true);
  item.onkeydown=event=>{if(event.key=="Enter"||event.key==" "){event.preventDefault();item.onclick()}}
 });
 if(focus){graph.querySelector(`[data-spread-box="${key}"]`).focus({preventScroll:true});details.scrollIntoView({block:"nearest"})}
}
/* The graph and the events of its boxes as a picture, because a report can only hold one. */
async function spreadPicture(){
 if(!current?.story.chain.length&&!current?.story.tried.length)return null;
 const {story,way}=current,graph=story.chain.length?graphSvg(current):null,image=graph&&new Image(),css=name=>getComputedStyle(root.document.documentElement).getPropertyValue(name).trim(),canvas=root.document.createElement("canvas"),ctx=canvas.getContext("2d"),WIDTH=Math.max(1000,(graph?.width||0)+56),SCALE=2,font=(size,weight="")=>{ctx.font=`${weight} ${size}px Segoe UI,sans-serif`};
 if(graph){image.src="data:image/svg+xml;charset=utf-8,"+encodeURIComponent(graph.svg);await image.decode()}
 // Drawn twice: once to measure the height, and once for real.
 const draw=paint=>{
  let y=24;
  const text=(value,x,size,weight,color)=>{
   font(size,weight);ctx.fillStyle=color;let line="";const put=()=>{y+=size*1.45;if(paint)ctx.fillText(line,x,y);line=""};
   for(const word of String(value).split(" ")){if(line&&ctx.measureText(line+" "+word).width>WIDTH-x-24)put();line+=(line?" ":"")+word}
   put()
  },fg=css("--tx"),mut=css("--mut");
  const card=({row,how,steps},number)=>{
   y+=14;if(row.via)text("↓ "+how,28,14,600,css("--acc"));
   text(`${number?number+".  ":""}${nameOf(row.account)}`,28,17,600,fg);if(how&&!row.via)text(how,50,13,"",mut);
   let date="";
   for(const {mark,title,from,tags} of steps.slice(0,SHOWN)){
    const today=day(mark.first);if(today!=date)text(today,50,12,"",mut);date=today;
    const top=y;text(clock(mark.first),50,14,"",mut);y=top;text(`${title}${mark.count>1?` (${mark.count} times)`:""}${from?`, ${from}`:""}`,104,14,600,mark.passive?mut:fg);
    if(tags.length)text(tags.map(tag=>tag.text).join("  ·  "),104,12,"",mut)
   }
   if(steps.length>SHOWN)text(`and ${count(steps.length-SHOWN,"more step","more steps")}`,104,12,"",mut)
  };
  text(headline(story,way),28,16,600,fg);if(graph){y+=20;if(paint)ctx.drawImage(image,28,y,graph.width,graph.height);y+=graph.height+10}if(way.text&&graph)text(way.text,28,13,"",mut);story.chain.forEach((entry,index)=>card(entry,index+1));
  if(story.apart.length){y+=20;text("Has a finding, but shares nothing with the others",28,15,600,mut);story.apart.forEach((entry,index)=>card(entry,story.chain.length+index+1))}
  if(story.tried.length){y+=20;text("Only got a message or had a failed try",28,15,600,mut);text(story.tried.map(({row})=>nameOf(row.account)).join(", "),28,13,"",fg)}
  return y+24
 };
 const height=draw(false);canvas.width=WIDTH*SCALE;canvas.height=Math.min(16000,Math.ceil(height*SCALE));
 ctx.scale(SCALE,SCALE);ctx.fillStyle=css("--bg");ctx.fillRect(0,0,WIDTH,height);draw(true);return canvas
}
/* `isCurrent` says whether this view is still the one on screen once the answer arrives. */
async function showSpread(box,isCurrent){
 current=null;box.innerHTML='<div class="empty">Checking the logs…</div>';root.onresize=null;
 const indicators=(C.iocs||[]).filter(({value})=>String(value||"").trim()).map(({kind,value})=>({kind,value:value.trim()}));
 let answer;
 try{
  const response=await api(`/cases/${encodeURIComponent(CID)}/spread`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({indicators})});
  if(!response.ok)throw Error(await response.text()||"The logs could not be checked.");
  answer=await response.json()
 }catch(error){if(isCurrent())box.innerHTML=`<div class="empty">Could not check the logs: ${esc(error.message)}</div>`;return}
 if(!isCurrent())return;
 const {rows,hidden}=spreadRows(answer,C.findings,indicators),story=spreadStory(rows,indicators),first=story.chain[0]?.row.account;
 let trace=null;
 if(first){
  try{const response=await api(`/cases/${encodeURIComponent(CID)}/trace`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind:"user",value:first})});if(response.ok)trace=await response.json()}catch(error){}
  if(!isCurrent())return
 }
 current={story,answer,hidden,way:{...wayIn(trace),repos:trace?.repos||[]}};
 box.innerHTML=`<div id="spread-scroll">${storyHtml(current)}</div>`;choose(box,"start",false)
}
Object.assign(root,{showSpread,spreadPicture})
})(globalThis);
