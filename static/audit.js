"use strict";
/* The Audit popup: what changed in the case, when and on which computer, with a way to each change that is still there
   and a button to undo or redo it. `src/audit.rs` records the entries and `src/undo.rs` turns them back. */
(root=>{
const inNode=typeof module!=="undefined"&&module.exports;
/* Each part of a case that is recorded: what one item is called, several of them, and the tab it is on. */
const AREAS={
 case:["the case","","overview"],details:["case details","","overview"],writeup:["the write-up","","overview"],links:["a linked case","linked cases","overview"],
 tasks:["a task","tasks","tasks"],timeline:["a timeline entry","timeline entries","timeline"],
 logs:["a log file","log files","logs"],log_sets:["a log set","log sets","logs"],events:["a log event","log events","logs"],log_requests:["a log request","log requests","logs"],log_tools:["the tools in the log guide","","logs"],
 findings:["a finding","findings","findings"],exclusions:["an exclusion","exclusions","findings"],
 iocs:["an indicator","indicators","iocs"],entities:["an observed entity","observed entities","iocs"],
 graph:["a graph connection","graph connections","graph"],evidence:["an evidence file","evidence files","evidence"],report:["the report","","report"],notes:["an investigator note","investigator notes","notes"]
};
const FIELDS={ts:"time",ip:"IP address",detail:"details",kind:"type",due:"due date",targets:"people",from:"first day",to:"last day",text:"text",value:"value",owner:"owner",label:"label",status:"status",title:"title",note:"note"};
const tabOf=entry=>(AREAS[entry.area]||["","","overview"])[2];
const plural=(count,word)=>`${Number(count).toLocaleString("en-US")} ${word}${count==1?"":"s"}`;

/* What an undo or redo is about, told as it first happened. */
function original(entry){
 if(!entry.was)return entry;
 return{...entry,action:entry.was,...entry.action=="undone"?{before:entry.after,after:entry.before}:{}}
}
/* What the change comes down to now: something added is gone again when it is undone. */
function effect(entry){
 const action=entry.was||entry.action,turned=entry.action=="undone"||!!entry.undo?.undone;
 return turned&&({added:"removed",removed:"added"})[action]||action
}
/* What happened, in a few words. `labels` has the names of the fields on Overview and of the report's sections. */
function headline(entry,labels={}){
 if(entry.was)return`${entry.action=="undone"?"Undid":"Redid"}: ${headline({...original(entry),was:""},labels)}`;
 const {action,area,field="",before="",after="",count}=entry,[one,many]=AREAS[area]||[area,area],label=labels[field]||field.replaceAll("_"," ");
 if(area=="case"){
  if(action=="created")return"Created the case";
  if(action=="imported")return"Imported the case from a package";
  if(field=="archived")return after?"Archived the case":"Took the case out of the archive";
  return`Changed the case ${({title:"title",mode:"mode",category_label:"category"})[field]||label}`
 }
 if(area=="logs"){
  if(field=="zone")return"Changed the time zone of a log file";
  if(field=="columns")return"Matched the columns of a log file";
  return action=="added"?"Imported a log file":entry.name?"Removed a log file":"Cleared the logs"
 }
 if(area=="findings"&&!(count>1)){
  // A review that is gone means that the finding is back under "To review".
  return({kept:"Kept a finding",dismissed:"Dismissed a finding"})[action=="removed"?"":after]||"Put a finding back to review"
 }
 if(area=="report"){
  if(field=="review")return`${after=="approved"?"Marked as reviewed":"Asked for changes to"}: ${labels["report:"+entry.id]||entry.id}`;
  return field=="finalized"?"Finalized the report":"Reopened the report as a draft"
 }
 if(area=="events")return"Changed the ATT&CK techniques of a log event";
 if(area=="log_tools")return"Changed the tools in the log guide";
 if(area=="tasks"&&field=="order")return"Reordered the tasks";
 if(area=="links"&&field=="unlinked"&&!(count>1))return after?"Unlinked a case":"Linked a case again";
 const several=count>1&&!entry.id;
 if(action=="added")return several?`Added ${count} ${many}`:`Added ${one}`;
 if(action=="removed")return several?`Removed ${count} ${many}`:`Removed ${one}`;
 if(area=="details"||area=="writeup")return`Changed ${label}`;
 const item=several?`${count} ${many}`:one;
 if(area=="tasks"&&field=="done"&&several)return`Changed whether ${item} are done`;
 if(area=="evidence"&&field=="skip"&&several)return`Changed whether ${item} are in the report`;
 if(area=="tasks"&&field=="done"&&!several)return after?"Completed a task":"Reopened a task";
 if(area=="evidence"&&field=="skip"&&!several)return after?"Left evidence out of the report":"Put evidence back in the report";
 if(field=="lookups")return`Looked up ${item}`;
 return`Changed the ${FIELDS[field]||label} of ${item}`
}
/* Lines that were taken out and put in, leaving out what stayed the same. */
function lineChanges(before="",after=""){
 const old=before?before.split("\n"):[],now=after?after.split("\n"):[],count=lines=>lines.reduce((all,line)=>all.set(line,(all.get(line)||0)+1),new Map());
 const without=(lines,others)=>{const left=count(others);return lines.filter(line=>{const more=left.get(line)||0;if(more)left.set(line,more-1);return!more})};
 return{removed:without(old,now),added:without(now,old)}
}
/* Whether what was changed is still in the case. `sets` are the IDs of its log sets. */
function stillThere(entry,data,sets=[],entries=[]){
 const {area,id="",field=""}=entry,has=(list,key="id")=>(list||[]).some(item=>item[key]===id);
 if(effect(entry)=="removed"&&(!id||["logs","log_sets"].includes(area)))return false;
 if(area=="case")return field=="title";
 if(area=="details"||area=="writeup"||area=="log_tools"||area=="report")return true;
 if(!id)return area=="tasks"||entry.count>1; // several at once: their tab is the place
 if(area=="tasks")return(data.checklist||[]).some(task=>task.text===taskText(entry));
 if(area=="graph")return(data.edges||[]).some(edge=>`${edge.a} – ${edge.b}`===id);
 if(area=="timeline")return has(data.timeline);
 if(area=="iocs")return iocIndex(data,id)>=0;
 if(area=="entities")return has(data.entities);
 if(area=="notes")return has(data.notes_log);
 if(area=="evidence")return has(data.evidence);
 if(area=="links")return has(data.links);
 if(area=="log_requests")return has(data.log_guide?.requests);
 if(area=="exclusions")return has(data.finding_exclusions);
 if(["logs","log_sets","events"].includes(area))return sets.includes(area=="log_sets"?id:logSetNow(entry,entries));
 return area=="findings"
}
/* Tasks are named by their text, which the change itself may be about. */
const taskText=entry=>entry.field!="text"?entry.id:entry.undo?.undone?entry.before:entry.after;
/* The log set that holds the logs of an entry now. New files go into a set without a name, `default`. Saving that set
   gives its logs an ID of their own. Returns "" when the logs were removed. */
function logSetNow(entry,entries){
 const [id,event]=String(entry.id||"").split(":");if(id!="default")return id;
 const later=entries.filter(other=>other!==entry&&other.at>=entry.at).reverse(); // the entries are the newest first
 for(const other of later){
  if(other.area=="log_sets"&&other.action=="added"&&other.count!=null)return other.id;
  if(other.area=="logs"&&other.action=="removed"&&other.id=="default"&&(!other.name||!event&&other.name==entry.name))return""
 }
 return id
}
/* Indicators have no ID until they are corrected. src/audit.rs names them in the same way. */
function iocIndex(data,id){return(data.iocs||[]).findIndex(ioc=>(ioc.id||`ioc:${ioc.kind}|${String(ioc.value).trim().toLowerCase()}`)===id)}
const person=entry=>[entry.by,entry.computer].filter(Boolean).join(" on ")||"Unknown";
function shownEntries(entries,{tab="all",who="all",query=""},words){
 const wanted=query.trim().toLowerCase();
 return entries.filter(entry=>(tab=="all"||tabOf(entry)==tab)&&(who=="all"||person(entry)==who)&&(!wanted||words(entry).toLowerCase().includes(wanted)))
}
const tested={AREAS,headline,effect,lineChanges,stillThere,iocIndex,logSetNow,person,shownEntries};
if(inNode){module.exports=tested;return}

/* ---------- the page ---------- */
const PAGE=100,get=id=>root.document.getElementById(id);
let caseId="",answer=null,failure="",sets=[],filter={},most=PAGE,request=0,going=0,turning=false;

function labels(){
 const fields=formFor().flatMap(([,list])=>list).map(([key,label])=>[key,label]);
 return{...Object.fromEntries(fields),...Object.fromEntries(REPORT_SECTIONS.map(([key,label])=>["report:"+key,label]))}
}
/* The names in a list are of files, people or indicators, so they are shown as they are. */
function valueText(entry,value){
 if(entry.field=="ts")return value?fmtInDisplayZone(Number(value)).replace(".000",""):"No timestamp";
 if(entry.area=="log_tools"){const tools=guideTools(C.log_guide?.custom||[]),all=[...tools.first,...tools.more];return value.split("\n").map(id=>all.find(tool=>tool.id==id)?.name||id).join("\n")}
 if(entry.area=="log_requests"&&entry.field=="status")return REQUEST_STATES.find(([state])=>state==value)?.[1]||value;
 if(entry.area=="iocs")return value.split("\n").map(line=>KINDS.find(([kind])=>kind==line)?.[1]||line).join("\n");
 return value
}
function nameOf(entry){
 entry=original(entry);
 if(entry.area=="links")return answer.titles[entry.id]||entry.name||"";
 return entry.area=="details"||entry.area=="writeup"||entry.name==entry.after?"":entry.name||"" // a new name is shown as what it changed to
}
function detailHtml(entry){
 const {area,field="",count}=entry,before=valueText(entry,entry.before||""),after=valueText(entry,entry.after||"");
 const line=(kind,text)=>text?`<div class="audit-${kind}"><span class="unseen">${kind=="old"?"Before: ":"After: "}</span>${esc(text)}</div>`:"";
 if(area=="logs"){
  const events=count==null?"":plural(count,"event"),set=entry.before||entry.after;
  if(field=="zone")return line("new",`${entry.after?entry.after.replaceAll("_"," "):"Time zone unknown"}${events?` · ${events}`:""}`);
  return field?"":`<div class="sub">${esc([events,set&&`log set “${set}”`].filter(Boolean).join(" · "))}</div>`
 }
 if(area=="log_sets"&&!field)return count==null?"":`<div class="sub">${plural(count,"event")}</div>`;
 if(["findings","report"].includes(area)&&!(count>1)||["done","skip","archived","unlinked"].includes(field)&&!(count>1))return"";
 if(effect({...entry,undo:null})=="added"&&!(count>1))return"";
 if(!before.includes("\n")&&!after.includes("\n")){
  if(before&&after)return`<div class="audit-change"><span class="audit-old"><span class="unseen">Before: </span>${esc(before)}</span><span aria-hidden="true">→</span><span class="audit-new"><span class="unseen">After: </span>${esc(after)}</span></div>`;
  return line("old",before)+line("new",after)
 }
 const {removed,added}=lineChanges(before,after),all=removed.map(text=>line("old",text)).concat(added.map(text=>line("new",text)));
 return all.length>4?`${all.slice(0,3).join("")}<details><summary>${plural(all.length-3,"more line")}</summary>${all.slice(3).join("")}</details>`:all.join("")
}
const clock=at=>fmtInDisplayZone(at).replace(/\.\d{3}/,"");
function rowHtml(entry,index,names){
 const name=nameOf(entry),there=stillThere(entry,C,sets,answer.entries),[day,time]=clock(entry.at).split(/ (.*)/);
 const since=entry.since&&entry.since!=entry.at?`Typed from ${clock(entry.since)} to ${clock(entry.at)}`:"";
 return`<li class="audit-row${entry.undo?.undone?" is-undone":""}"><time title="${esc(since||`${day} ${time}`)}">${esc(time.split(" ")[0].slice(0,5))}</time><div class="audit-what"><strong>${esc(headline(entry,names))}</strong>${entry.undo?.undone?' <span class="audit-undone">Undone</span>':""}${name?`<div class="audit-name">${esc(name)}</div>`:""}${detailHtml(entry)}</div><div class="audit-who sub">${esc(person(entry))}</div><div class="audit-go">${there?`<button type="button" data-audit-go="${index}">Go to change</button>`:effect(entry)=="removed"||["created","imported"].includes(entry.action)||entry.area=="case"?"":'<span class="sub">No longer in the case</span>'}${undoHtml(entry,index)}</div></li>`
}
function undoHtml({undo},index){
 if(!undo)return"";
 const word=undo.undone?"Redo":"Undo";
 if(undo.why)return`<span class="sub audit-cannot">Can't ${word.toLowerCase()}${help(undo.why,`why this can't be ${undo.undone?"redone":"undone"}`)}</span>`;
 return`<button type="button" data-audit-turn="${index}">${word}</button>`
}
const words=names=>entry=>[headline(entry,names),nameOf(entry),entry.before,entry.after,person(entry)].filter(Boolean).join("\n");
function drawList(){
 const names=labels(),found=shownEntries(answer.entries,filter,words(names)),rows=found.slice(0,most);let day="",html="";
 rows.forEach(entry=>{
  const on=clock(entry.at).split(" ")[0];
  if(on!=day){html+=`${day?"</ol>":""}<h3>${esc(on)}</h3><ol class="audit-list">`;day=on}
  html+=rowHtml(entry,answer.entries.indexOf(entry),names)
 });
 get("audit-list").innerHTML=rows.length?html+"</ol>":`<div class="empty">${answer.entries.length?"No changes match these filters.":"No changes recorded yet. What you do in this case from now on is listed here."}</div>`;
 get("audit-count").textContent=found.length==answer.entries.length?plural(found.length,"change"):`${found.length} of ${plural(answer.entries.length,"change")}`;
 get("audit-more").hidden=found.length<=most;
 get("audit-list").querySelectorAll("[data-audit-go]").forEach(button=>button.onclick=()=>goTo(answer.entries[button.dataset.auditGo]));
 get("audit-list").querySelectorAll("[data-audit-turn]").forEach(button=>button.onclick=()=>turn(answer.entries[button.dataset.auditTurn],button))
}
function draw(){
 const pane=get("case-audit-content");
 get("case-audit-about").innerHTML=help(`The time, the account that was signed in to the computer, and the computer's name. LogLens has no sign-in of its own, so it can't tell who was at the keyboard.\nAnyone who can open the case folder can also edit these records, so use them to follow the work, not as proof.\nChanges made with a version before 0.9.0 are not listed.\nUndo puts back what was there before. Redo brings the change in again. Both are listed as changes too. If something was changed again later, undo the later change first.`,"the audit trail");
 get("audit-count").textContent="";
 if(!answer){pane.innerHTML=`<div class="empty" role="status">${failure?`Could not read the changes: ${esc(failure)}`:"Reading the changes…"}</div>`;return}
 const tabs=[...TABS,["notes","Notes"]].filter(([key])=>answer.entries.some(entry=>tabOf(entry)==key)),people=[...new Set(answer.entries.map(person))].sort();
 if(!tabs.some(([key])=>key==filter.tab))filter.tab="all";if(!people.includes(filter.who))filter.who="all";
 const options=(list,chosen)=>list.map(([value,label])=>`<option value="${esc(value)}" ${value==chosen?"selected":""}>${esc(label)}</option>`).join("");
 pane.innerHTML=`${answer.unreadable?`<p class="over" role="status">${plural(answer.unreadable,"file")} of this audit trail could not be read, so some changes may be missing. ${answer.unreadable==1?"It":"They"} may still be syncing.</p>`:""}
 <div class="audit-tools"><label>Where<select id="audit-tab">${options([["all","Everywhere"],...tabs],filter.tab)}</select></label>${people.length>1?`<label>Who<select id="audit-who">${options([["all","Everyone"],...people.map(name=>[name,name])],filter.who)}</select></label>`:""}<input type="search" id="audit-search" value="${esc(filter.query)}" placeholder="Search changes" aria-label="Search changes"></div>
 <div id="audit-list"></div><button type="button" id="audit-more" hidden>Show more</button>`;
 const change=(key,value)=>{filter[key]=value;most=PAGE;drawList()};
 get("audit-tab").onchange=event=>change("tab",event.target.value);
 if(get("audit-who"))get("audit-who").onchange=event=>change("who",event.target.value);
 get("audit-search").oninput=event=>change("query",event.target.value);
 get("audit-more").onclick=()=>{most+=PAGE;drawList()};
 drawList()
}

/* ---------- going to a change ---------- */
/* Each finds the element of a change on its tab, or nothing while the tab is still being drawn. */
const FINDERS={
 case:()=>get("ctitle"),
 details:({id})=>root.document.querySelector(`#p-overview [data-k="${CSS.escape(id)}"]`),
 writeup:({id})=>root.document.querySelector(`#p-overview [data-response-phase="${CSS.escape(id)}"]`),
 links:({id})=>root.document.querySelector(`#linked-cases [data-linked-case="${CSS.escape(id)}"]`),
 tasks:entry=>root.document.querySelector(`#p-tasks [data-task-drop="${C.checklist.findIndex(task=>task.text===taskText(entry))}"]`),
 timeline:({id,field})=>{const card=root.document.querySelector(`#p-timeline [data-timeline-index="${C.timeline.findIndex(entry=>entry.id===id)}"]`);if(card&&field=="ts")card.querySelector("details").open=true;return card},
 iocs:({id})=>root.document.querySelector(`#p-iocs [data-ioc-index="${iocIndex(C,id)}"]`),
 entities:({id})=>root.document.querySelector(`#p-iocs [data-entity-note="${CSS.escape(id)}"]`)?.closest("[data-entity-card]"),
 evidence:({id})=>root.document.querySelector(`#p-evidence [data-evidence-row="${CSS.escape(id)}"]`),
 report:({id})=>id?root.document.querySelector(`#p-report [data-report-section="${CSS.escape(id)}"]`):get("report-final-state"),
 exclusions:({id})=>{const open=get("finding-exclude");if(open?.getAttribute("aria-expanded")=="false")open.click();return root.document.querySelector(`#p-findings [data-exclusion-remove="${CSS.escape(id)}"]`)?.parentElement},
 notes:({id})=>root.document.querySelector(`#notes-content [data-note-id="${CSS.escape(id)}"]`)?.closest("li"),
 log_requests:({id})=>root.document.querySelector(`#guide-content [data-guide-request="${CSS.escape(id)}"]`)
};
/* The address of a change. The tabs open findings, log sets and events by themselves. */
function address(entry){
 const {area,id}=entry;
 const at=(tab,values={})=>`#/case/${encodeURIComponent(CID)}/${tab}${Object.keys(values).length?"?"+Object.entries(values).map(([key,value])=>`${key}=${encodeURIComponent(value)}`).join("&"):""}`;
 if(area=="findings"&&id)return at("findings",{finding:id});
 if(area=="events"){return at("logs",{repo:logSetNow(entry,answer.entries),event:id.split(":")[1]})}
 if(["logs","log_sets"].includes(area)&&id)return at("logs",{repo:area=="logs"?logSetNow(entry,answer.entries):id});
 return at(tabOf({area}))
}
async function goTo(entry){
 get("case-audit-dialog").close();
 const step=++going,id=CID,find=entry.id||!["tasks","timeline","iocs"].includes(entry.area)?FINDERS[entry.area]:null;
 if(entry.area=="notes")openCaseNotes(entry.id);
 else if(["log_requests","log_tools"].includes(entry.area))openLogGuide();
 else{
  // Filters on the tab could hide what the analyst wants to see.
  timelineQuery="";timelineSourceFilter="all";iocSearch="";iocKindFilter="all";if(entry.area=="entities")observedEntitiesExpanded=true;
  // On the right tab already, the address may stay the same, and then nothing would be drawn.
  const target=address(entry);if(root.location.hash==target)await route();else root.location.hash=target
 }
 if(!find||entry.area!="notes"&&!entry.id&&entry.area!="report")return;
 for(let tries=0;tries<40;tries++){
  await new Promise(done=>setTimeout(done,100));
  if(step!=going||CID!=id&&CID)return;
  if(!["notes","log_requests"].includes(entry.area)&&TAB!=tabOf(entry))continue;
  const found=C&&find(entry);if(!found)continue;
  for(let outer=found.closest("details");outer;outer=outer.parentElement.closest("details"))outer.open=true;
  if(!found.getClientRects().length)continue;
  showPlace(found);return
 }
 toast("This can't be shown on its tab any more.")
}

/* Undoes or redoes a change. The server does it, because only it has the earlier values. */
async function turn(entry,button){
 if(turning)return;
 turning=true;button.disabled=true;
 const id=CID;
 try{
  await flush();
  const response=await api(`/cases/${id}/audit/${encodeURIComponent(entry.key)}/undo`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({turn:entry.undo.turn})});
  if(!response.ok)throw Error(await response.text()||`The server answered ${response.status}.`);
  const done=await response.json();
  if(CID!=id)return;
  adoptCase(done.case,done.revision);useCaseLookups();invalidateIocSummary();redrawCase();
  // These two are not drawn again with the others, because that would lose the view.
  if(TAB=="graph")rGraph();if(TAB=="logs")load();
  toast(done.undone?"Undone.":"Redone.")
 }catch(problem){toast(problem.message)}
 finally{turning=false;button.disabled=false}
 if(CID==id&&get("case-audit-dialog").open)await rAudit(entry.key)
}
/* Draws the list again with the button that was used in the same place, although there is a new row at the top. */
function drawAround(key){
 const box=get("case-audit-content"),find=()=>{const at=answer?.entries.findIndex(entry=>entry.key==key);return get("audit-list")?.querySelector(`[data-audit-go="${at}"],[data-audit-turn="${at}"]`)?.closest("li")};
 return before=>{
  if(before===undefined)return find()?.getBoundingClientRect().top;
  const row=find();if(!row)return;
  box.scrollTop+=row.getBoundingClientRect().top-before;
  row.querySelector("[data-audit-turn]")?.focus({preventScroll:true})
 }
}
/* `key` names the entry that was just undone or redone. */
async function rAudit(key=""){
 const id=CID,step=++request;
 if(caseId!=id){caseId=id;answer=null;failure="";sets=[];most=PAGE;filter={tab:"all",who:"all",query:""}}
 if(!answer)draw();
 let next=null,error="";
 try{
  const [changes,logs,cases]=await Promise.all([api(`/cases/${id}/audit`),api(`/cases/${id}/log-repositories`),api("/cases")]);
  if(!changes.ok)throw Error(await changes.text()||`The server answered ${changes.status}.`);
  next=await changes.json();
  if(logs.ok)sets=(await logs.json()).repositories.map(set=>set.id);
  next.titles=cases.ok?Object.fromEntries((await cases.json()).map(other=>[other.id,other.title])):{}
 }catch(problem){error=problem.message}
 if(step!=request||CID!=id||!get("case-audit-dialog").open)return;
 const typing=root.document.activeElement?.id=="audit-search"&&!!answer;
 if(JSON.stringify(next)==JSON.stringify(answer)&&get("audit-list")){drawList();return}
 const around=drawAround(key),place=key?around():undefined;
 answer=next;failure=error;draw();
 if(place!==undefined)around(place);
 if(typing){const box=get("audit-search");box.focus();box.setSelectionRange(box.value.length,box.value.length)}
}
async function openAudit(){
 const id=CID;
 get("case-audit-dialog").showModal();
 if(caseId!=id)get("case-audit-content").innerHTML="";
 // What was typed just now belongs in the list. When it can't be saved, the page says so.
 try{await flush()}catch(problem){toast("Could not save case: "+problem.message)}
 if(CID==id&&get("case-audit-dialog").open)rAudit()
}
get("case-audit-close").onclick=()=>get("case-audit-dialog").close();
Object.assign(root,{rAudit,openAudit})
})(globalThis);
