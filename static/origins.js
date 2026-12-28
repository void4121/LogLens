"use strict";
/* Where something in a case was added from: a finding, Trace back, a log event, the graph, a note and so on.
   What someone typed has an origin too, "person". It doesn't say who, because LogLens has no accounts.
   Each entry keeps its own `origin`. Lines of the text boxes on Overview have no entry of their own, so theirs are in
   `C.line_origins`, found by the text of the line. The mark that shows an origin opens the place it names. */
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
const lineOrigin=(list,field,text)=>(list||[]).find(item=>item.field===field&&item.text===trimmed(text))?.origin||null;
/* Remembers where new lines came from. `lines` is the whole field as it is now: what is no longer in it is forgotten. */
function markLines(list,field,added,origin,lines){
 const now=new Set(lines.map(trimmed)),fresh=new Set(added.map(trimmed).filter(text=>text&&now.has(text)));
 return[...(list||[]).filter(item=>item.field!==field||now.has(item.text)&&!fresh.has(item.text)),...[...fresh].map(text=>({field,text,origin}))]
}
/* Still the same line after an edit. One that was mostly replaced is the analyst's own. */
function stillThere(before,after){
 const shorter=Math.min(before.length,after.length);let start=0,end=0;
 while(start<shorter&&before[start]===after[start])start++;
 while(end<shorter-start&&before.at(-1-end)===after.at(-1-end))end++;
 return after.length>0&&(start+end)*3>=before.length
}
/* Keeps the origins of lines while they are edited. `before` and `after` are all lines of the field. */
function followLines(list,field,before,after){
 if(!(list||[]).some(item=>item.field===field))return list||[];
 const old=before.map(trimmed),now=after.map(trimmed);let start=0,end=0;
 while(start<Math.min(old.length,now.length)&&old[start]===now[start])start++;
 while(end<Math.min(old.length,now.length)-start&&old.at(-1-end)===now.at(-1-end))end++;
 const changed=new Map();
 for(let i=start;i<Math.min(old.length,now.length)-end;i++)if(old[i]&&!now.includes(old[i])&&stillThere(old[i],now[i]))changed.set(old[i],now[i]);
 return changed.size?list.map(item=>item.field===field&&changed.has(item.text)?{...item,text:changed.get(item.text)}:item):list
}
/* Lines that someone typed: what is in `after`, wasn't in `before`, and doesn't come from anywhere else. */
function markTyped(list,field,before,after,origin){
 const old=new Set(before.map(trimmed)),now=new Set(after.map(trimmed));
 const kept=(list||[]).filter(item=>item.field!==field||item.origin.from!=="person"||now.has(item.text));
 const fresh=[...now].filter(text=>text&&!old.has(text)&&!lineOrigin(kept,field,text));
 return[...kept,...fresh.map(text=>({field,text,origin}))]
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
/* The marks of one text box: which lines came from where. Lines from the same place are listed together. */
function lineGroups(list,field,lines){
 const groups=new Map();
 lines.forEach((line,index)=>{
  const origin=lineOrigin(list,field,line);if(!origin)return;
  const {at,...place}=noNames(origin),key=JSON.stringify(place);
  if(groups.has(key))groups.get(key).lines.push(index+1);else groups.set(key,{origin,lines:[index+1]})
 });
 return[...groups.values()]
}
/* Lines from before origins were kept: `guess` works out where a line is from by its text. */
function withGuesses(list,field,lines,guess){
 const known=list||[],texts=[...new Set(lines.map(trimmed))].filter(text=>text&&!lineOrigin(known,field,text));
 return[...known,...texts.map(text=>({field,text,origin:guess(text)})).filter(({origin})=>origin)]
}
/* What to paint behind a text box: its rows, each made of the pieces that have an origin of their own. Several entries
   can share a row, such as "a@example.org, b@example.org". `lines` are the entries. */
function paintRows(text,lines,originOf){
 const rows=text.split(/\r?\n/),from=line=>originOf(line)?.from||"";
 if(rows.length>1||lines.length<2)return rows.map(row=>[{text:row,from:from(row)}]);
 return[text.split(/([,;])/).map((piece,index)=>({text:piece,from:index%2?"":from(piece)}))]
}
/* "Line 2" or "Lines 2-4, 7". Entries that share a row are items. */
function lineNumbers(numbers,word="Line"){
 const runs=[];
 for(const number of numbers){const last=runs.at(-1);if(last&&last[1]===number-1)last[1]=number;else runs.push([number,number])}
 return`${word}${numbers.length===1?"":"s"} ${runs.map(([from,to])=>from===to?from:`${from}-${to}`).join(", ")}`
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
const tested={timelineOrigins,entityOrigin,iocOrigin,lineOrigin,markLines,followLines,lineGroups,withGuesses,markTyped,writtenBy,addedBy,paintRows,lineNumbers,originHref};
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
/* `prefix` says what the mark is about, when it isn't the whole entry. */
function originMark(origin,prefix=""){
 if(!origin||!NAMES[origin.from])return"";
 if(origin.from==="unknown")return`<span class="origin-mark unknown" title="LogLens didn't keep track of this when it was added">${prefix?`<span>${esc(prefix)}</span>`:""}Source not recorded</span>`;
 if(["person","created"].includes(origin.from)){
  const how=origin.from==="person"?"Entered by an investigator":"Filled in when the case was created";
  return`<span class="origin-mark" data-from="${origin.from}" title="${esc(`${how}${origin.at?`, ${fmtInDisplayZone(origin.at)}`:""}`)}">${prefix?`<span>${esc(prefix)}</span>`:""}<b>${NAMES[origin.from]}</b></span>`
 }
 const name=NAMES[origin.from],href=originHref(origin,CID),note=origin.from==="note"&&origin.target&&C.notes_log?.some(({id})=>id===origin.target);
 const added=origin.at?`Added from ${name} on ${fmtInDisplayZone(origin.at)}`:`From ${name}`,detail=origin.name?`: ${origin.name}`:"";
 const inside=`${prefix?`<span>${esc(prefix)}</span>`:""}<b>${esc(name)}</b>${origin.name?`<span class="origin-name">${esc(origin.name)}</span>`:""}`;
 if(href)return`<a class="origin-mark" data-from="${origin.from}" href="${esc(href)}" title="${esc(`${added}${detail}. Click to open it.`)}">${inside}</a>`;
 if(note)return`<button type="button" class="origin-mark" data-from="note" data-origin-note="${esc(origin.target)}" title="${esc(`${added}. Click to open the note.`)}">${inside}</button>`;
 return`<span class="origin-mark" data-from="${origin.from}" title="${esc(added+detail)}">${inside}</span>`
}
const originMarks=origins=>{const marks=origins.map(origin=>originMark(origin)).join("");return marks?`<div class="origin-marks">${marks}</div>`:""};
/* The marks of a field on Overview and Report: under the text box, or under each bullet of an assisted write-up. */
const lineMarkBox=(field,index="")=>`<div class="origin-marks" data-line-marks="${esc(field)}" data-line-index="${index}"></div>`;
const CASE_TITLE="case_title";
const fieldLines=field=>field===CASE_TITLE?[C.title||""]:duplicateLines(field).lines;
/* Numbers the lines of a text box and colors each like its mark, so that "Lines 2-4" can be found. This is a copy of the
   text behind the box, laid out in the same way. Nothing is measured, because that is slow. */
function paintLines(area,lines,originOf){
 let box=area.closest(".line-box");
 if(!box){box=root.document.createElement("span");box.className="line-box";area.replaceWith(box);box.innerHTML='<span class="line-paint" aria-hidden="true"></span>';box.append(area);area.addEventListener("scroll",()=>{box.firstChild.scrollTop=area.scrollTop})}
 const rows=lines.filter(trimmed).length>1?paintRows(area.value,lines,originOf):[];
 box.classList.toggle("numbered",rows.length>1);
 box.firstChild.innerHTML=rows.map(row=>rows.length>1?`<span class="line-row" data-from="${row[0].from}">${esc(row[0].text)||"&#8203;"}</span>`:row.map(({text,from})=>`<span data-from="${from}">${esc(text)}</span>`).join("")).join("")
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
  const lines=fieldLines(name),places=new Set(lineGroups(known(name,lines),name,lines).filter(({origin})=>origin.from!=="unknown").map(({origin})=>origin.from).filter(from=>NAMES[from]));
  box.innerHTML=[...places].map(from=>`<span class="origin-mark" data-from="${from}" title="Open the section to see which lines are from here."><b>${NAMES[from]}</b></span>`).join("")
 });
 root.document.querySelectorAll(":is(#p-overview,#p-report) [data-line-marks]").forEach(box=>{
  const name=box.dataset.lineMarks,index=box.dataset.lineIndex;if(field&&name!==field)return;
  const lines=fieldLines(name),origins=known(name,lines);
  if(index!==""){box.innerHTML=originMark(lineOrigin(origins,name,lines[index]));return}
  const area=box.parentElement.querySelector("textarea"),word=area&&!area.value.includes("\n")?"Item":"Line";
  box.innerHTML=lineGroups(origins,name,lines).map(group=>originMark(group.origin,lines.filter(trimmed).length>1?lineNumbers(group.lines,word):"")).join("");
  if(area)paintLines(area,lines,line=>lineOrigin(origins,name,line))
 })
}
/* Call after adding lines to a field. */
function markAdded(field,added,origin){C.line_origins=markLines(C.line_origins,field,added,origin,duplicateLines(field).lines)}
/* Changes a text box that the analyst types in. `change` stores the new text. What was only a guess is kept once the
   line changes, because its text no longer gives it away. */
function editLines(field,change){
 const before=[...fieldLines(field)],old=new Set(before.map(trimmed)),stored=new Set(C.line_origins||[]);
 const known=withGuesses(C.line_origins,field,before,text=>{const origin=lineGuesser()(field)(text);return origin?.from==="created"?null:origin});change();
 const after=fieldLines(field),followed=followLines(known,field,before,after).filter(item=>stored.has(item)||!old.has(item.text));
 C.line_origins=markTyped(followed,field,before,after,typedOrigin());drawLineMarks(field)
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
