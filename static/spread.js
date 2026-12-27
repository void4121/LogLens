"use strict";
/* "How it spread" on the Graph tab: the attack told account by account, in words. Each account says what it shares with
   an earlier one, and lists what happened on it. `src/spread.rs` finds the events. */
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
 for(const row of shown){
  row.via=null;
  for(const mark of row.marks){
   const value=shared(mark).find(value=>start.get(value).row!=row);
   if(value){const from=start.get(value);row.via={value,account:from.row.account,from:from.mark,to:mark};break}
  }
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
 const how=(row,index)=>{
  if(row.via){
   const time=row.via.to.first-row.via.from.first,kind=indicators.find(({value})=>value==row.via.value)?.kind||"ip";
   return`${time<MINUTE?"Less than a minute":lengthOf(time)} after ${shortName(row.via.account)}, with the same ${SHARED[kind]||"value"}: ${row.via.value}`
  }
  return index?"Shares no address or IOC with the accounts above":"The first account with signs of the attack"
 };
 return{chain:chain.map((row,index)=>({row,how:how(row,index),steps:row.marks.map(stepOf)})),apart:apart.map(row=>({row,how:"",steps:row.marks.map(stepOf)})),tried:rows.filter(row=>!row.reached).map(row=>({row,steps:row.marks.map(stepOf)}))}
}
const tested={countedSigns,spreadRows,spreadStory,stepOf};
if(inNode){module.exports=tested;return}

/* ---------- the page ---------- */
const SHOWN=5;
let current=null;
const nameOf=account=>account||"No account in the log";
const count=(number,one,many)=>`${number.toLocaleString("en-US")} ${number==1?one:many}`;
const day=time=>{const {year,month,day}=displayClock(time);return`${year}-${month}-${day}`},clock=time=>{const {hour,minute}=displayClock(time);return`${hour}:${minute}`};
const zone=time=>fmtInDisplayZone(time).slice(fmt(time).length+1);
function nextOnes(linked){
 const named=linked.slice(0,3).map(({row})=>`${shortName(row.account)} at ${day(row.via.to.first)==day(row.via.from.first)?"":day(row.via.to.first)+" "}${clock(row.via.to.first)}`),more=linked.length-named.length;
 if(more)named.push(count(more,"more account","more accounts"));
 return`Then on ${named.length>1?`${named.slice(0,-1).join(", ")} and ${named.at(-1)}`:named[0]}.`
}
/* The answer in a sentence or two, above the accounts. */
function headline({chain,apart,tried}){
 if(!chain.length)return tried.length?"No account shows that anything succeeded. The accounts below only got a message or had a failed try.":"";
 const {row}=chain[0],others=chain.length-1;
 return`It first shows on ${nameOf(row.account)}, on ${day(row.first)} at ${clock(row.first)} ${zone(row.first)}. `+
  (chain.some(({row})=>row.via)?nextOnes(chain.filter(({row})=>row.via)):others?`${count(others,"more account has","more accounts have")} signs too, but nothing links them.`:apart.length||tried.length?"No other account shares an address or IOC with it.":"No other account shows signs.")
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
 return`${row.via?`<div class="spread-link">↓ ${esc(how)}</div>`:""}<article class="guide-card spread-card"><header>${number?`<span class="spread-number">${number}</span>`:""}<div><h3>${esc(nameOf(row.account))}</h3>${how&&!row.via?`<div class="sub">${esc(how)}</div>`:""}</div>${row.account?`<a href="${esc(traceAddress(CID,"user",row.account))}">Trace back</a>`:""}</header>
 <ol>${stepsHtml(steps.slice(0,SHOWN))}</ol>${steps.length>SHOWN?`<details><summary>${count(steps.length-SHOWN,"more step","more steps")}</summary><ol>${stepsHtml(steps.slice(SHOWN))}</ol></details>`:""}</article>`
}
function storyHtml({story,answer,hidden}){
 if(!answer.events)return'<div class="empty">No logs in this case yet. Import some on the Logs tab.</div>';
 const {chain,apart,tried}=story,notes=notesOf(answer,hidden);
 if(!chain.length&&!tried.length)return`<div class="empty">No finding or IOC shows in these logs yet. Add an IOC, or check the Findings tab.${notes?`<p>${esc(notes)}</p>`:""}</div>`;
 return`<div class="spread-story"><p class="spread-headline">${esc(headline(story))}</p>${notes?`<p class="sub">${esc(notes)}</p>`:""}
 ${chain.map((entry,index)=>cardHtml(entry,index+1)).join("")}
 ${apart.length?`<h3>Has a finding, but shares nothing with the others</h3>${apart.map(entry=>cardHtml(entry)).join("")}`:""}
 ${tried.length?`<details class="guide-card spread-tried" ${chain.length?"":"open"}><summary>${count(tried.length,"account","accounts")} only got a message or had a failed try</summary>${tried.map(({row,steps})=>`<details><summary><b>${esc(nameOf(row.account))}</b> <span class="sub">${esc([...new Set(steps.map(({title})=>title))].join(", "))}</span></summary><ol>${stepsHtml(steps)}</ol></details>`).join("")}</details>`:""}</div>`
}
/* The same story as a picture, because a report can only hold one. */
function spreadPicture(){
 if(!current?.story.chain.length&&!current?.story.tried.length)return null;
 const {story}=current,css=name=>getComputedStyle(root.document.documentElement).getPropertyValue(name).trim(),canvas=root.document.createElement("canvas"),ctx=canvas.getContext("2d"),WIDTH=1000,SCALE=2,font=(size,weight="")=>{ctx.font=`${weight} ${size}px Segoe UI,sans-serif`};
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
  text(headline(story),28,16,600,fg);story.chain.forEach((entry,index)=>card(entry,index+1));
  if(story.apart.length){y+=20;text("Has a finding, but shares nothing with the others",28,15,600,mut);story.apart.forEach(entry=>card(entry))}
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
 const {rows,hidden}=spreadRows(answer,C.findings,indicators);current={story:spreadStory(rows,indicators),answer,hidden};
 box.innerHTML=`<div id="spread-scroll">${storyHtml(current)}</div>`
}
Object.assign(root,{showSpread,spreadPicture})
})(globalThis);
