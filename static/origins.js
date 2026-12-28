"use strict";
/* Where something in a case was added from: a finding, Trace back, a log event, the graph, a note and so on.
   What someone typed has an origin too, "person". It doesn't say who, because LogLens has no accounts.
   Each entry keeps its own `origin`. Lines of the text boxes on Overview have no entry of their own, so theirs are in
   `C.line_origins`, found by the text of the line. When someone changes such a line, `parts` says which of its text is
   theirs. The mark that shows an origin opens the place it names. */
(root=>{
const inNode=typeof module!=="undefined"&&module.exports;
const NAMES={finding:"Findings",trace:"Trace back",logs:"Logs",graph:"Graph",note:"Investigator notes",ai:"AI import",details:"Case details",playbook:"Playbook",person:"Investigator",created:"New case",unknown:"Not recorded"};
const trimmed=text=>String(text??"").trim();

/* ---------- entries ---------- */
/* The places a timeline entry came from: where it was added, and its log event. Older entries only say it in their source. */
function timelineOrigins(entry,notes=[]){
 const found=[];
 if(entry.origin)found.push(entry.origin);
 else if(entry.ev==null&&entry.source==="analyst note")found.push({from:"note",target:notes.find(note=>note.text===entry.detail)?.id||""});
 else if(entry.ev==null&&entry.source==="AI import")found.push({from:"ai"});
 if(entry.ev!=null&&entry.origin?.from!=="logs")found.push({from:"logs",name:entry.source,ev:entry.ev,repo:entry.repo||"default"});
 return found
}
/* Older indicators don't say where they are from, but may be linked to an attribute that was saved from a log event. */
function entityOrigin(entity){
 if(entity.origin)return entity.origin;
 return entity.event_ids?.length?{from:"logs",name:entity.field,ev:entity.event_ids[0]}:null
}
function iocOrigin(ioc,entities=[]){
 if(ioc.origin)return ioc.origin;
 const entity=entities.find(({id})=>(ioc.source_entities||[]).includes(id));
 return entity?entityOrigin(entity):null
}

/* ---------- lines ---------- */
const lineItem=(list,field,text)=>(list||[]).find(item=>item.field===field&&item.text===trimmed(text))||null;
const lineOrigin=(list,field,text)=>lineItem(list,field,text)?.origin||null;
/* Remembers where new lines came from. `lines` is the whole field as it is now: what is no longer in it is forgotten. */
function markLines(list,field,added,origin,lines){
 const now=new Set(lines.flatMap(text=>String(text??"").split(/\r?\n/)).map(trimmed)),fresh=new Set(added.flatMap(text=>String(text??"").split(/\r?\n/)).map(trimmed).filter(text=>text&&now.has(text)));
 return[...(list||[]).filter(item=>item.field!==field||now.has(item.text)&&!fresh.has(item.text)),...[...fresh].map(text=>({field,text,origin}))]
}
/* The origin of each character of a line. */
function owners(line,item){
 const all=new Array(line.length).fill(item?.origin||null),offset=line.length-line.trimStart().length;
 for(const {start,end,origin} of item?.parts||[])all.fill(origin,offset+start,offset+end);
 return all
}
const placeOf=origin=>{if(!origin)return"";const {at,...place}=noNames(origin);return JSON.stringify(place)};
/* What to keep for a line, from the origin of each of its characters: the origin of most of the text that nobody typed,
   and the parts that are from elsewhere. A line without such text is the analyst's own. */
function itemOf(field,line,all,typed){
 const offset=line.length-line.trimStart().length,text=trimmed(line),runs=[];
 for(let index=0;index<text.length;index++){
  const origin=all[offset+index]||{from:"unknown"},last=runs.at(-1),blank=/\s/.test(text[index]);
  if(last&&(blank||placeOf(last.origin)===placeOf(origin))){last.end=index+1;last.size+=blank?0:1}else runs.push({start:index,end:index+1,size:1,origin})
 }
 const sizes=new Map();for(const {origin,size} of runs)if(origin.from!=="person")sizes.set(placeOf(origin),(sizes.get(placeOf(origin))||0)+size);
 const most=[...sizes].sort((a,b)=>b[1]-a[1])[0]?.[0],origin=runs.find(run=>placeOf(run.origin)===most)?.origin;
 if(!origin)return{field,text,origin:runs[0]?.origin||typed};
 const parts=runs.filter(run=>placeOf(run.origin)!==most).map(({start,end,origin})=>({start,end,origin}));
 return{field,text,origin,...(parts.length?{parts}:{})}
}
/* Follows the lines of a field through an edit. Only what was added or changed is `typed`. `before` and `after` are all
   lines of the field. */
function followEdit(list,field,before,after,typed){
 let first=0,last=0;const shorter=Math.min(before.length,after.length);
 while(first<shorter&&before[first]===after[first])first++;
 while(last<shorter-first&&before.at(-1-last)===after.at(-1-last))last++;
 const oldLines=before.slice(first,before.length-last),newLines=after.slice(first,after.length-last);
 const old=oldLines.join("\n"),now=newLines.join("\n"),all=oldLines.flatMap((line,index)=>[...(index?[null]:[]),...owners(line,lineItem(list,field,line))]);
 const room=Math.min(old.length,now.length),half=code=>code>=0xd800&&code<0xdc00;let start=0,end=0;
 while(start<room&&old[start]===now[start])start++;
 if(start&&half(old.charCodeAt(start-1)))start--;
 while(end<room-start&&old.at(-1-end)===now.at(-1-end))end++;
 if(end&&half(old.charCodeAt(old.length-end-1)))end--;
 // Text typed over a line may begin or end with the same letters by chance. Little of the line is left then.
 const head=start-(old.lastIndexOf("\n",start-1)+1),until=old.indexOf("\n",old.length-end),tail=(until<0?old.length:until)-(old.length-end),gone=old.length-end-start;
 const kept=head+tail,own=gone>3&&(kept<3||now.length-end>start&&kept*3<kept+gone);
 const next=[...all.slice(0,start),...new Array(now.length-end-start).fill(typed),...all.slice(old.length-end)];
 if(own)next.fill(typed,start-head,now.length-end+tail);
 const added=[];let at=0;
 for(const line of newLines){
  const text=trimmed(line);
  // A line that is known already was moved or put back.
  if(text&&![...(list||[]),...added].some(item=>item.field===field&&item.text===text))added.push(itemOf(field,line,next.slice(at,at+line.length),typed));
  at+=line.length+1
 }
 // Lines that were cut are remembered, because they may be pasted elsewhere.
 const texts=new Set(after.map(trimmed)),edited=now.trim()?new Set(oldLines.map(trimmed)):new Set();
 return[...(list||[]).filter(item=>item.field!==field||texts.has(item.text)||!edited.has(item.text)&&item.origin.from!=="person"),...added]
}
/* A line that gets its old text back, such as with Ctrl+Z, gets its old mark back too. `memory` has the lines as they
   were before each edit, with null for those that nothing was stored about. */
const lineKey=(field,text)=>`${field}\n${trimmed(text)}`;
function rememberLines(memory,list,field,before){
 for(const line of before){
  const item=lineItem(list,field,line);
  if(trimmed(line)&&(item?.origin.from!=="person"||item.parts))memory.set(lineKey(field,line),item)
 }
}
function bringBack(memory,followed,known){
 return followed.flatMap(item=>{
  const key=lineKey(item.field,item.text);if(known.includes(item)||!memory.has(key))return[item];
  const old=memory.get(key);return old?[old]:[]
 })
}
/* When someone wrote a line, from the audit trail. `entries` are its entries, the newest first. */
function writtenBy(entries,field,text){
 const lines=value=>String(value||"").split(/\r?\n/).map(trimmed),says=value=>trimmed(value)===text||lines(value).includes(text);
 const entry=entries.find(entry=>entry.field===(field==="case_title"?"title":field)&&["details","writeup","case"].includes(entry.area)&&says(entry.after)&&!says(entry.before));
 if(entry)return{from:"person",at:entry.at};
 const created=["case_title","status","owner","reference","severity","notes","date"].includes(field)&&entries.find(({area,action})=>area==="case"&&action==="created");
 return created?{from:"created",at:created.at}:null
}
/* When someone added an entry by hand, from the audit trail. */
function addedBy(entries,area,id){
 const entry=id&&entries.find(entry=>entry.area===area&&entry.action==="added"&&entry.id===id);
 return entry?{from:"person",at:entry.at}:null
}
/* Test builds kept the account and the computer of whoever typed something. They are not shown. */
const noNames=origin=>["person","created"].includes(origin.from)?{from:origin.from,at:origin.at}:origin;
/* The places that some lines came from, each once. */
function lineSources(list,field,lines){
 const places=new Map();
 for(const line of lines)for(const {text,origin} of linePieces(line,lineItem(list,field,line)))if(origin&&trimmed(text)&&!places.has(placeOf(origin)))places.set(placeOf(origin),origin);
 return[...places.values()]
}
/* Lines from before origins were kept: `guess` works out where a line is from by its text. */
function withGuesses(list,field,lines,guess){
 const known=list||[],texts=[...new Set(lines.map(trimmed))].filter(text=>text&&!lineOrigin(known,field,text));
 return[...known,...texts.map(text=>({field,text,origin:guess(text)})).filter(({origin})=>origin)]
}
/* A line as pieces from one place each. `part` is set for what was added to a line that is from elsewhere. */
function linePieces(line,item){
 const offset=line.length-line.trimStart().length,pieces=[];let at=0;
 const add=(end,origin,part)=>{if(end>at)pieces.push({text:line.slice(at,end),origin,part});at=Math.max(at,end)};
 for(const {start,end,origin} of item?.parts||[]){add(offset+start,item.origin,false);add(offset+end,origin,true)}
 add(line.length,item?.origin||null,false);
 return pieces
}
/* What to paint behind a text box, as pieces that together are its text. Several entries can share a row, such as
   "a@example.org, b@example.org". `lines` are the entries. */
function paintPieces(text,lines,itemFor){
 const between=!text.includes("\n")&&lines.length>1?/([,;])/:/(\r?\n)/;
 return text.split(between).flatMap((piece,index)=>index%2?[{text:piece,origin:null,part:false}]:linePieces(piece,itemFor(piece)))
}

/* ---------- going back ---------- */
/* The address that opens the place, or "" when there is nothing to open. A note has none, because it opens over the page. */
function originHref(origin,caseId){
 const at=(tab,values)=>`#/case/${encodeURIComponent(caseId)}/${tab}?${Object.entries(values).filter(([,value])=>value!=null&&value!=="").map(([key,value])=>`${key}=${encodeURIComponent(value)}`).join("&")}`;
 if(origin.from==="finding"&&origin.target)return at("findings",{finding:origin.target});
 if(origin.from==="trace"&&origin.value)return at("findings",{kind:origin.kind,value:origin.value});
 if(origin.from==="logs"&&origin.ev!=null)return at("logs",{repo:origin.repo,event:origin.ev});
 if(origin.from==="graph"&&origin.target)return at("graph",{view:origin.target});
 if(origin.from==="graph"&&origin.value)return at("graph",{focus:`${origin.kind}:${origin.value}`});
 return""
}
const tested={timelineOrigins,entityOrigin,iocOrigin,lineOrigin,markLines,followEdit,rememberLines,bringBack,lineSources,withGuesses,writtenBy,addedBy,paintPieces,originHref};
if(inNode){module.exports=tested;return}

/* ---------- the page ---------- */
/* The audit trail of the open case. It says which older entries someone typed, and when. */
let audit={caseId:"",entries:[]};
const auditEntries=()=>audit.caseId===C?.id?audit.entries:[];
async function loadCaseAudit(){
 const caseId=C.id;if(audit.caseId===caseId)return;
 audit={caseId,entries:[]};
 try{
  const response=await api(`/cases/${encodeURIComponent(caseId)}/audit`);if(!response.ok)throw Error();
  const {entries}=await response.json();if(audit.caseId!==caseId)return;
  audit={caseId,entries,loaded:true};if(C?.id!==caseId)return;
  drawLineMarks();drawEntryMarks();drawRequested()
 }catch(error){if(audit.caseId===caseId)audit.caseId=""} // marks are shown without what only the audit trail knows
}
const typedOrigin=()=>newOrigin("person");
/* "Not recorded", once it is certain that nothing else is known. */
const unknownOrigin=()=>audit.caseId===C.id&&audit.loaded?{from:"unknown"}:null;
/* Every entry has a mark on Report: where it was added from, or else that someone typed it. */
function entryOrigins(area,item){
 const known=(area==="timeline"?timelineOrigins(item,C.notes_log):[area==="iocs"?iocOrigin(item,C.entities):item.origin]).filter(Boolean);if(known.length)return known;
 const category=CATS[C.category||"phishing"]||CATS.other;
 if(area==="tasks"&&(category.checklist||[]).some(({text})=>text===item.text))return[{from:"playbook",name:category.label||""}];
 if(area==="evidence"&&item.by)return[{from:"person",at:item.added}];
 const id=area==="tasks"?item.text:area==="iocs"?item.id||`ioc:${item.kind}|${trimmed(item.value).toLowerCase()}`:item.id;
 return[addedBy(auditEntries(),area,id)||unknownOrigin()]
}
function drawEntryMarks(){root.document.querySelectorAll("#p-report [data-report-sources]").forEach(list=>{list.outerHTML=reportSources(list.dataset.reportSources)})}
const newOrigin=(from,more={})=>({from,...more,at:Date.now()});
const eventOrigin=event=>newOrigin("logs",{name:event.file||event.source,ev:event.id,repo:activeLogRepoId});
function originMark(origin){
 if(!origin||!NAMES[origin.from])return"";
 if(origin.from==="unknown")return`<span class="origin-mark unknown" title="LogLens didn't keep track of this when it was added">Source not recorded</span>`;
 if(["person","created"].includes(origin.from)){
  const how=origin.from==="person"?"Entered by an investigator":"Filled in when the case was created";
  return`<span class="origin-mark" data-from="${origin.from}" title="${esc(`${how}${origin.at?`, ${fmtInDisplayZone(origin.at)}`:""}`)}"><b>${NAMES[origin.from]}</b></span>`
 }
 const name=NAMES[origin.from],href=originHref(origin,CID),note=origin.from==="note"&&origin.target&&C.notes_log?.some(({id})=>id===origin.target);
 const added=origin.at?`Added from ${name} on ${fmtInDisplayZone(origin.at)}`:`From ${name}`,detail=origin.name?`: ${origin.name}`:"";
 const inside=`<b>${esc(name)}</b>${origin.name?`<span class="origin-name">${esc(origin.name)}</span>`:""}`;
 if(href)return`<a class="origin-mark" data-from="${origin.from}" href="${esc(href)}" title="${esc(`${added}${detail}. Click to open it.`)}">${inside}</a>`;
 if(note)return`<button type="button" class="origin-mark" data-from="note" data-origin-note="${esc(origin.target)}" title="${esc(`${added}. Click to open the note.`)}">${inside}</button>`;
 return`<span class="origin-mark" data-from="${origin.from}" title="${esc(added+detail)}">${inside}</span>`
}
const originMarks=origins=>{const marks=origins.map(origin=>originMark(origin)).join("");return marks?`<div class="origin-marks">${marks}</div>`:""};
/* The marks of a field on Overview and Report: under the text box, or under each bullet of an assisted write-up. */
const lineMarkBox=(field,index="")=>`<div class="origin-marks" data-line-marks="${esc(field)}" data-line-index="${index}"></div>`;
const CASE_TITLE="case_title";
const fieldLines=field=>field===CASE_TITLE?[C.title||""]:duplicateLines(field).lines;
/* Colors the text of a box like its marks. This is a copy of the text behind the box, laid out in the same way. Nothing is
   measured, because that is slow. */
function paintText(area,pieces){
 let box=area.closest(".line-box");
 if(!box){box=root.document.createElement("span");box.className="line-box";area.replaceWith(box);box.innerHTML='<span class="line-paint" aria-hidden="true"></span>';box.append(area);area.addEventListener("scroll",()=>{box.firstChild.scrollTop=area.scrollTop})}
 box.firstChild.innerHTML=pieces.map(({text,origin,part})=>origin?`<span data-from="${origin.from}"${part?" data-part":""}>${esc(text)}</span>`:esc(text)).join("")
}
/* Guesses only from the exact text that LogLens writes, or from the audit trail. */
function lineGuesser(){
 const category=CATS[C.category||"phishing"]||CATS.other,suggested=category.responseAttributes||DEFAULT_RESPONSE_ATTRIBUTES;
 const drafted=draftResponse({category:C.category||"phishing",fields:C.fields,intake:C.intake||[]}),has=(lists,field,text)=>(lists[field]||[]).some(line=>trimmed(line)===text);
 return field=>text=>{
  if(has(suggested,field,text))return{from:"playbook",name:category.label||""};
  if(has(drafted,field,text))return{from:"details"};
  return/^Likely start: .* This is the earliest sign in the imported logs\.$/.test(text)?{from:"trace"}:writtenBy(auditEntries(),field,text)
 }
}
/* A closed section of the write-up shows the places its lines came from. */
function drawLineMarks(field=""){
 const guess=lineGuesser(),known=(name,lines)=>withGuesses(C.line_origins,name,lines,text=>guess(name)(text)||unknownOrigin());
 root.document.querySelectorAll("#p-overview [data-line-sources]").forEach(box=>{
  const name=box.dataset.lineSources;if(field&&name!==field)return;
  const lines=fieldLines(name),places=new Set(lineSources(known(name,lines),name,lines).map(({from})=>from).filter(from=>from!=="unknown").filter(from=>NAMES[from]));
  box.innerHTML=[...places].map(from=>`<span class="origin-mark" data-from="${from}" title="Open the section to see which lines are from here."><b>${NAMES[from]}</b></span>`).join("")
 });
 root.document.querySelectorAll(":is(#p-overview,#p-report) [data-line-marks]").forEach(box=>{
  const name=box.dataset.lineMarks,index=box.dataset.lineIndex;if(field&&name!==field)return;
  const lines=index===""?fieldLines(name):[fieldLines(name)[index]||""],items=known(name,lines),sources=lineSources(items,name,lines),area=box.parentElement.querySelector("textarea");
  box.innerHTML=sources.map(origin=>originMark(origin)).join("");
  // One line from one place needs no color, because its mark is right below it.
  if(area)paintText(area,sources.length>1||lines.filter(trimmed).length>1?paintPieces(area.value,lines,line=>lineItem(items,name,line)):[])
 })
}
/* Call after adding lines to a field. */
function markAdded(field,added,origin){C.line_origins=markLines(C.line_origins,field,added,origin,duplicateLines(field).lines)}
let earlierLines={caseId:"",memory:new Map()};
/* Changes a text box that the analyst types in. `change` stores the new text. What was only a guess is kept once the
   line changes, because its text no longer gives it away. */
function editLines(field,change){
 if(earlierLines.caseId!==C.id)earlierLines={caseId:C.id,memory:new Map()};
 const before=[...fieldLines(field)],stored=new Set(C.line_origins||[]),known=withGuesses(C.line_origins,field,before,lineGuesser()(field));
 rememberLines(earlierLines.memory,C.line_origins,field,before);change();
 const followed=bringBack(earlierLines.memory,followEdit(known,field,before,fieldLines(field),typedOrigin()),known),guessed=new Set(known.filter(item=>!stored.has(item)));
 C.line_origins=followed.filter(item=>!guessed.has(item));drawLineMarks(field)
}
/* A choice or a date has no text to follow: who changed it chose all of it. */
function editChoice(field,change){change();markAdded(field,fieldLines(field),typedOrigin());drawLineMarks(field)}
root.document.addEventListener("click",event=>{
 const mark=event.target.closest?.("[data-origin-note]");if(!mark)return;
 openCaseNotes(mark.dataset.originNote);const note=root.document.querySelector(`#notes-content [data-note-id="${CSS.escape(mark.dataset.originNote)}"]`);
 if(note)showPlace(note.parentElement)
});
/* Brings a place into view and highlights it for a moment. */
function showPlace(element){
 element.scrollIntoView({block:"center"});element.classList.remove("origin-found");void element.offsetWidth;element.classList.add("origin-found")
}
Object.assign(root,tested,{newOrigin,typedOrigin,loadCaseAudit,auditEntries,entryOrigins,eventOrigin,originMark,originMarks,lineMarkBox,drawLineMarks,markAdded,editLines,editChoice,showPlace})
})(globalThis);
