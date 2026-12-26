"use strict";
/* "How it spread" on the Graph tab: one row for each account, in the order that a finding or an indicator first shows on
   it, and a line to the account where the same address or indicator was seen before. `src/spread.rs` finds the events. */
(root=>{
const inNode=typeof module!=="undefined"&&module.exports;
const {reviewOf}=inNode?require("./findings.js"):root;
const MINUTE=6e4,HOUR=36e5,DAY=864e5,MAX_ROWS=60;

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
/* Where each time goes. Long stretches with nothing in them are cut out, so that an attack of an hour isn't one dot in a week. */
function timeAxis(marks,width){
 const spans=marks.map(({first,last})=>[first,last]).sort((a,b)=>a[0]-b[0]),busy=[];
 for(const [first,last] of spans){const open=busy.at(-1);if(open&&first<=open[1])open[1]=Math.max(open[1],last);else busy.push([first,last])}
 let left=busy.at(-1)[1]-busy[0][0];
 const most=Math.max(0,Math.min(6,Math.floor(width/160)-1)),cuts=new Set();
 for(const [index,gap] of busy.slice(1).map(([first],index)=>[index,first-busy[index][1]]).sort((a,b)=>b[1]-a[1])){
  if(cuts.size>=most||gap<30*MINUTE||gap<left*.25)break;
  cuts.add(index);left-=gap
 }
 const parts=[];
 busy.forEach(([first,last],index)=>{if(!index||cuts.has(index-1))parts.push({first,last});else parts.at(-1).last=last});
 const GAP=62,LEAST=54,room=Math.max(parts.length*LEAST,width-GAP*(parts.length-1)),weight=parts.reduce((sum,{first,last})=>sum+Math.sqrt(last-first),0);
 let x=0;
 for(const part of parts){
  part.x=x;part.width=LEAST+(room-parts.length*LEAST)*(weight?Math.sqrt(part.last-part.first)/weight:1/parts.length);
  x+=part.width+GAP
 }
 const PAD=12;
 const at=time=>{const part=parts.findLast(({first})=>first<=time)||parts[0],inside=part.width-PAD*2;return part.x+PAD+(part.last>part.first?Math.min(1,(time-part.first)/(part.last-part.first))*inside:inside/2)};
 return{at,parts,breaks:parts.slice(1).map((part,index)=>({x:part.x-GAP/2,text:lengthOf(part.first-parts[index].last)}))}
}
/* Round times inside one part of the axis. `offset` is how far the shown clock is from UTC. */
function timeTicks(part,offset=0){
 const steps=[1,2,5,10,15,30,60,120,180,360,720,1440,2880,10080,20160,40320].map(minutes=>minutes*MINUTE),span=part.last-part.first;
 if(!span)return[part.first];
 const step=steps.find(step=>span/step*64<=part.width)||steps.at(-1),ticks=[];
 for(let time=Math.ceil((part.first+offset)/step)*step-offset;time<=part.last;time+=step)ticks.push(time);
 return ticks.length?ticks:[part.first]
}
const tested={countedSigns,spreadRows,timeAxis,timeTicks};
if(inNode){module.exports=tested;return}

/* ---------- the page ---------- */
const NAME="No account in the log",ROW=50,TOP=128;
const reasons=mark=>[...mark.signs.map(sign=>sign.title),...mark.found.map(value=>"IOC: "+value)];
const span=mark=>mark.first==mark.last?fmtInDisplayZone(mark.first):`${fmtInDisplayZone(mark.first)} to ${fmtInDisplayZone(mark.last)}`;
const nameOf=account=>account||NAME;
function under(row){
 if(row.via)return`${row.via.value}, after ${row.via.account?row.via.account.split("@")[0]:"an unnamed account"}`;
 if(!row.reached)return"Only received or tried";
 return reasons(row.marks.find(mark=>!mark.passive))[0]
}
const cut=(ctx,text,width)=>{if(ctx.measureText(text).width<=width)return text;let end=text.length;while(end&&ctx.measureText(text.slice(0,end)+"…").width>width)end--;return text.slice(0,end)+"…"};

/* Draws the rows, and returns where each mark is so that it can be pointed at. */
function draw(canvas,view,width,height,selected){
 const css=name=>getComputedStyle(root.document.documentElement).getPropertyValue(name).trim(),dpr=root.devicePixelRatio||1,{rows,note}=view;
 const full=Math.max(height,TOP+rows.length*ROW+24);
 canvas.width=Math.floor(width*dpr);canvas.height=Math.floor(full*dpr);canvas.style.width=width+"px";canvas.style.height=full+"px";
 const ctx=canvas.getContext("2d"),fg=css("--tx"),mut=css("--mut"),line=css("--line"),bg=css("--bg"),bad=css("--bad"),acc=css("--acc"),font=(size,weight="")=>{ctx.font=`${weight} ${size}px Segoe UI,sans-serif`};
 ctx.setTransform(dpr,0,0,dpr,0,0);ctx.fillStyle=bg;ctx.fillRect(0,0,width,full);
 ctx.fillStyle=fg;font(17,600);ctx.fillText(GRAPH_VIEW_LABELS.timeline,18,28);ctx.fillStyle=mut;font(13);ctx.fillText(cut(ctx,note,width-36),18,49);
 if(!rows.length)return[];
 let at=18;
 const dot=(x,y,to,color,hollow)=>{ctx.beginPath();ctx.roundRect(x-6,y-6,Math.max(12,to-x+12),12,6);ctx.fillStyle=hollow?bg:color;ctx.fill();ctx.lineWidth=2;ctx.strokeStyle=hollow?color:bg;ctx.stroke()};
 for(const [color,hollow,text] of [[bad,false,"Finding"],[acc,false,"IOC"],[mut,true,"Only received or tried"]]){dot(at+6,71,0,color,hollow);ctx.fillStyle=fg;ctx.fillText(text,at+19,76);at+=ctx.measureText(text).width+38}
 ctx.strokeStyle=mut;ctx.lineWidth=1.5;ctx.beginPath();ctx.moveTo(at,71);ctx.lineTo(at+22,71);ctx.stroke();ctx.fillStyle=fg;ctx.fillText("Same address or IOC",at+29,76);

 const left=Math.min(330,width*.34),axis=timeAxis(rows.flatMap(row=>row.marks),width-left-16),bottom=TOP+rows.length*ROW,yOf=index=>TOP+(index+.5)*ROW,xOf=time=>left+axis.at(time);
 const clock=time=>displayClock(time),two=time=>{const {hour,minute}=clock(time);return`${hour}:${minute}`},day=time=>{const {year,month,day}=clock(time);return`${year}-${month}-${day}`};
 const offset=time=>Date.parse(wallText(clock(time))+"Z")-Math.floor(time/1000)*1000;
 let dated="",clear=0;
 for(const part of axis.parts){
  ctx.fillStyle=css("--pan");ctx.fillRect(left+part.x,TOP-6,part.width,bottom-TOP+6);
  const date=day(part.first);font(12,600);ctx.fillStyle=fg;if(date!=dated&&left+part.x>=clear){ctx.fillText(date,left+part.x,TOP-30);clear=left+part.x+ctx.measureText(date).width+8;dated=date}
  font(12);ctx.textAlign="center";
  for(const time of timeTicks(part,offset(part.first))){const x=xOf(time),days=part.last-part.first>3*DAY;ctx.strokeStyle=line;ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(x,TOP-6);ctx.lineTo(x,bottom);ctx.stroke();ctx.fillStyle=mut;ctx.fillText(days?day(time).slice(5):two(time),x,TOP-12)}
  ctx.textAlign="left"
 }
 ctx.textAlign="center";ctx.fillStyle=mut;font(11);
 for(const {x,text} of axis.breaks){ctx.fillText(text,left+x,TOP-12);ctx.setLineDash([3,4]);ctx.strokeStyle=line;ctx.beginPath();ctx.moveTo(left+x,TOP-4);ctx.lineTo(left+x,bottom);ctx.stroke();ctx.setLineDash([])}
 ctx.textAlign="left";

 const place=new Map(rows.map((row,index)=>[row.account,index])),spots=[];
 rows.forEach((row,index)=>{
  const y=yOf(index);
  if(row.account===selected){ctx.fillStyle=css("--pan2");ctx.fillRect(0,y-ROW/2,width,ROW)}
  ctx.strokeStyle=line;ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(0,y+ROW/2);ctx.lineTo(width,y+ROW/2);ctx.stroke();
  font(13,600);ctx.fillStyle=fg;ctx.fillText(cut(ctx,nameOf(row.account),left-34),18,y-3);font(12);ctx.fillStyle=mut;ctx.fillText(cut(ctx,under(row),left-34),18,y+14)
 });
 rows.forEach((row,index)=>{
  if(!row.via)return;
  const x0=xOf(row.via.from.first),y0=yOf(place.get(row.via.account)),x1=xOf(row.via.to.first),y1=yOf(index);
  ctx.strokeStyle=mut;ctx.lineWidth=1.5;ctx.beginPath();ctx.moveTo(x0,y0);ctx.lineTo(x0,y1);ctx.lineTo(x1,y1);ctx.stroke()
 });
 const rank=mark=>mark.passive?0:mark.signs.length?2:1;
 rows.forEach((row,index)=>[...row.marks].sort((a,b)=>rank(a)-rank(b)).forEach(mark=>{
  const x=xOf(mark.first),to=xOf(mark.last),y=yOf(index);dot(x,y,to,mark.signs.length?bad:acc,mark.passive);spots.push({x,to,y,row,mark})
 }));
 return spots
}

function panelHtml(row){
 const most=40,trace=row.account?`<p><a href="${esc(traceAddress(CID,"user",row.account))}">Trace back this account</a></p>`:"";
 return`<div class="spread-panel-head"><strong class="mono">${esc(nameOf(row.account))}</strong><button type="button" data-spread-close aria-label="Close">×</button></div>
 ${row.via?`<p>${esc(row.via.value)} was used here at ${esc(fmtInDisplayZone(row.via.to.first))}. It was first seen with <b>${esc(nameOf(row.via.account))}</b>, at ${esc(fmtInDisplayZone(row.via.from.first))}.</p>`:""}${trace}
 ${row.marks.slice(0,most).map((mark,index)=>`<div class="spread-event" data-spread-mark="${index}"><b>${esc(mark.event||"Event")}</b>${mark.count>1?` <span class="sub">× ${mark.count.toLocaleString("en-US")}</span>`:""}<div class="sub">${esc(span(mark))}${mark.ip?" · "+esc(mark.ip):""}</div>${reasons(mark).map(reason=>`<div>${esc(reason)}</div>`).join("")}<a href="${esc(`#/case/${encodeURIComponent(CID)}/logs?repo=${encodeURIComponent(mark.repo)}&event=${mark.id}`)}">Open in Logs</a></div>`).join("")}
 ${row.marks.length>most?`<p class="sub">${row.marks.length-most} more not listed.</p>`:""}`
}
function noteOf(answer,rows,hidden){
 if(!answer.events)return"No logs in this case yet. Import some on the Logs tab.";
 const parts=[rows.length?"Accounts in the order that something suspicious first happened on them.":"No finding or IOC shows in these logs yet. Add an IOC, or check the Findings tab."];
 if(hidden)parts.push(`${hidden} more accounts not shown.`);
 if(answer.left_out)parts.push("Only the first events are shown.");
 if(answer.unplaced)parts.push(`${answer.unplaced.toLocaleString("en-US")} events left out because their time is not certain.`);
 if(answer.unchecked.length)parts.push(`Could not read: ${answer.unchecked.join(", ")}.`);
 return parts.join(" ")
}
/* `isCurrent` says whether this view is still the one on screen once the answer arrives. */
async function showSpread(box,isCurrent){
 box.innerHTML='<div class="empty">Checking the logs…</div>';
 const indicators=(C.iocs||[]).filter(({value})=>String(value||"").trim()).map(({kind,value})=>({kind,value:value.trim()}));
 let answer;
 try{
  const response=await api(`/cases/${encodeURIComponent(CID)}/spread`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({indicators})});
  if(!response.ok)throw Error(await response.text()||"The logs could not be checked.");
  answer=await response.json()
 }catch(error){if(isCurrent())box.innerHTML=`<div class="empty">Could not check the logs: ${esc(error.message)}</div>`;return}
 if(!isCurrent())return;
 const {rows,hidden}=spreadRows(answer,C.findings,indicators),view={rows,note:noteOf(answer,rows,hidden)};
 box.innerHTML='<div id="spread-scroll"><canvas id="gc" role="img"></canvas></div><div id="spread-tip" class="map-tooltip" role="tooltip"></div><div id="gside" class="hide"></div>';
 const canvas=box.querySelector("#gc"),scroll=box.querySelector("#spread-scroll"),tip=box.querySelector("#spread-tip"),side=box.querySelector("#gside");
 canvas.setAttribute("aria-label",`${view.note} ${rows.map(row=>`${nameOf(row.account)}, ${fmtInDisplayZone(row.first)}`).join("; ")}`);
 let spots=[],selected=null;
 const redraw=()=>{side.classList.toggle("hide",!selected);spots=draw(canvas,view,Math.max(560,scroll.clientWidth-(selected?300:0)),scroll.clientHeight-1,selected?.account)};
 const near=event=>{const x=event.offsetX,y=event.offsetY;return{marks:spots.filter(spot=>Math.abs(spot.y-y)<12&&x>=spot.x-9&&x<=spot.to+9),row:rows[Math.floor((y-TOP)/ROW)]}};
 const hide=()=>{tip.style.display="none"};
 canvas.onpointermove=event=>{
  const {marks,row}=near(event);canvas.style.cursor=y(event)&&row?"pointer":"default";
  if(!marks.length)return hide();
  const listed=marks.slice(-4).reverse();
  tip.textContent=listed.map(({mark})=>`${mark.event||"Event"}${mark.count>1?` × ${mark.count}`:""}\n${span(mark)}${mark.ip?"\n"+mark.ip:""}\n${reasons(mark).join("\n")}`).join("\n\n")+(marks.length>4?`\n\nand ${marks.length-4} more`:"");
  tip.style.display="block";const frame=box.getBoundingClientRect(),left=event.clientX-frame.left,top=event.clientY-frame.top;
  tip.style.left=Math.max(8,Math.min(left+12,frame.width-tip.offsetWidth-8))+"px";tip.style.top=Math.max(8,Math.min(top+14,frame.height-tip.offsetHeight-8))+"px"
 };
 const y=event=>event.offsetY>=TOP;
 canvas.onpointerleave=hide;
 canvas.onclick=event=>{
  if(!y(event))return;const {marks,row}=near(event);if(!row)return;hide();
  selected=row;side.innerHTML=panelHtml(row);side.querySelector("[data-spread-close]").onclick=()=>{selected=null;redraw()};redraw();side.scrollTop=0;
  const wanted=marks.length&&side.querySelector(`[data-spread-mark="${row.marks.indexOf(marks.at(-1).mark)}"]`);if(wanted)showPlace(wanted)
 };
 redraw();
 root.onresize=()=>{if(canvas.isConnected)redraw()}
}
Object.assign(root,{showSpread})
})(globalThis);
