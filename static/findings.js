"use strict";
/* The Findings tab: what the rules found in the imported logs, how thoroughly each file could be checked, and Trace back.
   The search itself runs in `src/findings.rs` and `src/trace.rs`. This only shows the answers, and keeps the
   analyst's decisions in `C.findings`. Nothing found here enters the timeline or the report without a click. */
(root=>{
const LEVELS=["critical","high","medium","low"];
const KIND_NAMES={user:"Account",ip:"IP address",message:"Message ID",domain:"Domain",url:"URL",hash:"File hash",app:"App",host:"Computer",sender:"Sender"};
const STEP_NAMES={deliver:"Message arrived",click:"Link or file opened",entry:"Break-in attempt",signin:"Signed in",run:"Program run",persist:"Way back in",act:"Data or money",alert:"Alert"};
const PART_NAMES={entered:"Probably used by someone else",clicked:"Opened the link or file",tried:"Sign-ins tried, none seen to work",received:"Received the message"};

const reviewId=(finding,subject)=>`${finding.id}|${subject.kind}:${subject.value}`;
/* A dismissed finding comes back when it has more events than the analyst saw. */
function reviewOf(reviews,finding,subject){
 const review=(reviews||[]).find(item=>item.id==reviewId(finding,subject));
 if(!review)return{state:"open"};
 return review.state=="dismissed"&&subject.count>(review.events||0)?{state:"open",more:subject.count-(review.events||0)}:{state:review.state}
}
function setReview(reviews,finding,subject,state,at){
 const id=reviewId(finding,subject),rest=(reviews||[]).filter(item=>item.id!=id);
 return state=="open"?rest:[...rest,{id,state,at,events:subject.count}]
}
/* The worst first. A finding is listed when at least one account or address in it has the chosen state. */
function visibleFindings(answer,reviews,state){
 return answer.findings
  .map(finding=>({finding,subjects:finding.subjects.filter(subject=>reviewOf(reviews,finding,subject).state==state)}))
  .filter(({subjects})=>subjects.length)
  .sort((a,b)=>LEVELS.indexOf(a.finding.level)-LEVELS.indexOf(b.finding.level)||a.finding.title.localeCompare(b.finding.title))
}
function countStates(answer,reviews){
 const counts={open:0,kept:0,dismissed:0};
 for(const finding of answer.findings)for(const subject of finding.subjects)counts[reviewOf(reviews,finding,subject).state]++;
 return counts
}
const number=(count,one,many=one+"s")=>`${count.toLocaleString("en-US")} ${count==1?one:many}`;
/* How much one file can be trusted to show an attack. "partly" is for everything the analyst should know about. */
function fileCoverage(file){
 const limits=[];
 if(!file.known)limits.push("LogLens doesn't recognize this product, so only the general checks apply.");
 else if(!file.confirmed)limits.push("The vendor's public pages don't describe this export, so its columns are not confirmed and a check may miss events.");
 if(!file.people)limits.push("No accounts were recognized.");
 if(!file.addresses)limits.push("No IP addresses were recognized.");
 if(!file.timed)limits.push("No times were recognized, so its events can't be put in order.");
 else if(file.zone_unknown)limits.push("The time zone is unknown. Until you choose it on the Logs tab, this file isn't compared with the times in other files.");
 return{level:!file.known?"general":limits.length?"partly":"full",limits}
}
/* The kind of indicator a value would be, or nothing when it isn't one. */
const indicatorKind=kind=>["ip","user","domain","url","hash"].includes(kind)?kind:kind=="sender"?"user":kind=="app"?"other":"";
/* What the analyst typed, as a kind of value. */
function guessKind(text){
 const value=String(text).trim();
 if(/^https?:\/\//i.test(value))return"url";
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(value)||/^[0-9a-f]*:[0-9a-f:.]+$/i.test(value))return"ip";
 if(/^<.+@.+>$/.test(value))return"message";
 if(/@|\\/.test(value))return"user";
 if(/^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i.test(value))return"hash";
 if(/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(value))return"domain";
 return"user"
}
/* One line for the write-up. It says "likely", because logs can't show everything. */
function startLine(trace,time){
 const event=trace.start?.event;
 if(!event)return"";
 const who=[event.actor,event.ip].filter(Boolean).join(", ");
 return`Likely start: ${time(event.ts)}, ${event.event||event.log_type}${who?` (${who})`:""}, seen in ${event.file}. This is the earliest sign in the imported logs.`
}
const traceAddress=(caseId,kind,value)=>`#/case/${caseId}/findings?kind=${encodeURIComponent(kind)}&value=${encodeURIComponent(value)}`;
const tested={reviewId,reviewOf,setReview,visibleFindings,countStates,fileCoverage,guessKind,startLine,traceAddress,indicatorKind};
if(typeof module!=="undefined"&&module.exports){module.exports=tested;return}

/* ---------- the page ---------- */
let caseId="",answer=null,failure="",shown="open",trace=null,traceFailure="",asked={kind:"",value:""},tracing=false,library=null,upload=null,request=0,traceRequest=0,wantedFinding="";
const pane=()=>root.document.getElementById("p-findings");
const isOpen=id=>CID==id&&TAB=="findings";
const time=event=>event.ts==null?"No time":event.zone_unknown?`${fmtUtc(event.ts)} (time zone unknown)`:fmtInDisplayZone(event.ts);
const badge=level=>`<span class="severity-badge ${severityClass(level)}">${esc(level)}</span>`;
const techniques=list=>list.map(id=>`<a class="badge" href="${esc(attackTechniqueUrl(id))}" target="_blank" rel="noopener">${esc(id)}</a>`).join(" ");
const logAddress=(event,repos)=>`#/case/${CID}/logs?repo=${encodeURIComponent(repos[event.repo])}&event=${event.id}`;
const isPinned=event=>C.timeline.some(entry=>entry.ev===event.id);
/* An event row. `at` finds the event again when a button is pressed. */
const eventRow=(event,repos,at)=>`<tr><td class="finding-time">${esc(time(event))}</td><td><b>${esc(event.event||event.log_type)}</b><div class="sub">${esc([event.actor,event.ip].filter(Boolean).join(" · "))}</div>${event.summary?`<div class="finding-text">${esc(event.summary)}</div>`:""}<div class="sub">${esc(event.file)}</div></td><td class="finding-buttons"><a href="${esc(logAddress(event,repos))}">Open in Logs</a><button type="button" data-finding-pin="${at}" ${isPinned(event)?"disabled":""}>${isPinned(event)?"On timeline":"Pin to timeline"}</button></td></tr>`;

/* What an entry added from here remembers, so that the analyst can come back to it. */
const findingOrigin=(finding,subject)=>newOrigin("finding",{name:finding.title,target:reviewId(finding,subject)});
const traceOrigin=()=>newOrigin("trace",{name:asked.value,kind:asked.kind,value:asked.value});
function pinEvent(event,repos,note,origin){
 if(isPinned(event))return false;
 C.timeline.push({id:uid(),ts:event.ts,title:(event.event||event.log_type)+(event.actor?" - "+event.actor:""),ip:event.ip||"",detail:event.summary||"",note,source:event.log_type+" / "+event.source,ev:event.id,repo:repos[event.repo],origin});
 dirty();return true
}

function subjectHtml(finding,subject,place){
 const review=reviewOf(C.findings,finding,subject),shownEvents=subject.events.length;
 const span=subject.first==null?"":subject.first==subject.last?fmtInDisplayZone(subject.first):`${fmtInDisplayZone(subject.first)} to ${fmtInDisplayZone(subject.last)}`;
 const others=subject.kind=="user"?subject.ips.length?`From ${subject.ips.join(", ")}${subject.ip_count>subject.ips.length?` and ${subject.ip_count-subject.ips.length} more`:""}`:"":subject.people.length?`Accounts: ${subject.people.join(", ")}${subject.people_count>subject.people.length?` and ${subject.people_count-subject.people.length} more`:""}`:"";
 return`<div class="finding-subject" data-finding-place="${place}"><div class="finding-line"><div><strong class="mono">${esc(subject.value||"Not stated")}</strong> <span class="sub">${esc(KIND_NAMES[subject.kind]||"")} · ${number(subject.count,"event")}${span?" · "+esc(span):""}</span>${review.more?` <span class="badge">${number(review.more,"new event")} since you dismissed it</span>`:""}${others?`<div class="sub">${esc(others)}</div>`:""}</div>
 <div class="finding-buttons">${subject.value&&KIND_NAMES[subject.kind]?`<a href="${esc(traceAddress(CID,subject.kind,subject.value))}">Trace back</a>`:""}${review.state=="open"?`<button type="button" data-finding-state="kept">Keep</button><button type="button" data-finding-state="dismissed">Dismiss</button>`:`<button type="button" data-finding-state="open">Undo ${review.state=="kept"?"keep":"dismiss"}</button>`}</div></div>
 <details><summary>${shownEvents<subject.count?`First ${shownEvents} of ${number(subject.count,"event")}`:number(subject.count,"event")}</summary><table class="finding-events"><tbody>${subject.events.map((event,index)=>eventRow(event,answer.repos,`f:${place}:${index}`)).join("")}</tbody></table></details></div>`
}
function findingHtml({finding,subjects}){
 const place=answer.findings.indexOf(finding),hidden=finding.subject_count-finding.subjects.length;
 return`<article class="guide-card finding" data-finding="${esc(finding.id)}"><div class="finding-title">${badge(finding.level)}<h3>${esc(finding.title)}</h3>${techniques(finding.techniques)}</div>
 <p>${esc(finding.description)}</p>${finding.normal.length?`<p class="sub"><b>Can be normal:</b> ${esc(finding.normal.join(" "))}</p>`:""}
 ${subjects.map(subject=>subjectHtml(finding,subject,`${place}:${finding.subjects.indexOf(subject)}`)).join("")}
 ${hidden>0?`<p class="sub">${number(hidden,"more account or address","more accounts or addresses")} not listed.</p>`:""}
 <p class="sub finding-author">${finding.own?"Your rule":"Rule"} by ${esc(finding.author||"an unnamed author")}${finding.references.filter(link=>/^https?:\/\//i.test(link)).map(link=>` · <a href="${esc(link)}" target="_blank" rel="noopener">Reference</a>`).join("")}</p></article>`
}
function findingsHtml(){
 if(failure)return`<div class="empty">Could not check the logs: ${esc(failure)}</div>`;
 if(!answer)return`<div class="empty">Checking the logs…</div>`;
 if(!answer.events)return`<div class="empty">No logs in this case yet. Import some on the <a href="#/case/${CID}/logs">Logs tab</a>, and what looks suspicious is listed here.</div>`;
 const counts=countStates(answer,C.findings),list=visibleFindings(answer,C.findings,shown);
 return`<div class="finding-tabs" role="group" aria-label="Which findings to show">${[["open","To review"],["kept","Kept"],["dismissed","Dismissed"]].map(([state,label])=>`<button type="button" data-finding-show="${state}" aria-pressed="${state==shown}">${label} (${counts[state]})</button>`).join("")}</div>
 ${list.length?list.map(findingHtml).join(""):`<div class="empty">${shown!="open"?`Nothing ${shown} yet.`:counts.kept+counts.dismissed?"Everything has been reviewed.":"No rule matched. That doesn't prove that nothing happened: see below what could be checked in each file."}</div>`}`
}
function coverageHtml(){
 if(!answer?.events)return"";
 const names={full:"Checked",partly:"Checked in part",general:"General checks only"},limited=answer.files.filter(file=>fileCoverage(file).level!="full").length;
 return`<details class="guide-card" id="finding-coverage" ${limited||answer.unchecked.length?"open":""}><summary>What was checked: ${number(answer.events,"event")} in ${number(answer.files.length,"file")}, with ${number(answer.rules,"rule")}${limited?`. ${number(limited,"file")} with limits`:""}</summary>
 ${answer.unchecked.length?`<p class="guide-unconfirmed"><b>Not checked:</b> ${esc(answer.unchecked.join(", "))}. These logs could not be read.</p>`:""}
 <table class="finding-files"><thead><tr><th>File</th><th>Read as</th><th>Rules that fit</th><th>Coverage</th></tr></thead><tbody>${answer.files.map(file=>{const {level,limits}=fileCoverage(file);return`<tr><td>${esc(file.file)}<div class="sub">${number(file.events,"event")}</div></td><td>${esc(file.product)}</td><td>${file.rules}<div class="sub">${file.product_rules} for this product</div></td><td><b>${names[level]}</b>${limits.map(limit=>`<div class="sub">${esc(limit)}</div>`).join("")}</td></tr>`}).join("")}</tbody></table></details>`
}

function traceHtml(){
 if(tracing)return`<div class="empty">Following ${esc(asked.value)} through the logs…</div>`;
 if(traceFailure)return`<div class="empty">Could not trace this: ${esc(traceFailure)}</div>`;
 if(!trace)return"";
 const {repos}=trace;
 if(!trace.present)return`<div class="empty">“${esc(asked.value)}” isn't in the logs of this case as ${asked.kind=="ip"?"an":"a"} ${esc((KIND_NAMES[asked.kind]||"known value").replace(/^[A-Z](?=[a-z])/,letter=>letter.toLowerCase()))}. Check the spelling and the type.</div>`;
 const shared=trace.shared.length?`<p class="sub"><b>Not followed, because many people use it:</b> ${trace.shared.map(({kind,value,people})=>`${esc(KIND_NAMES[kind]||kind)} ${esc(value)} (${number(people,"account")})`).join(", ")}.</p>`:"";
 const limits=[...trace.gaps,...trace.unplaced.map(({file,events})=>`${number(events,"connected event")} in ${file} ${events==1?"has":"have"} no certain time, so ${events==1?"it is":"they are"} not in the steps below.`),...(trace.unchecked.length?[`Some logs could not be read: ${trace.unchecked.join(", ")}.`]:[])];
 const start=trace.start?`<div class="trace-start"><h3>Likely start: ${esc(trace.start.event.event||trace.start.event.log_type)}</h3><p>${esc(time(trace.start.event))}${trace.start.event.actor?" · "+esc(trace.start.event.actor):""}${trace.start.event.ip?" · "+esc(trace.start.event.ip):""}</p><p>${esc(trace.start.text)}</p><button type="button" id="trace-writeup">Add to the write-up</button> <button type="button" id="trace-pin-all">Pin suspicious steps to timeline</button></div>`:`<div class="empty">Nothing suspicious is connected to “${esc(asked.value)}” in these logs.</div>`;
 return`${start}${limits.length?`<div class="guide-unconfirmed"><b>What these logs can't show</b><ul>${limits.map(limit=>`<li>${esc(limit)}</li>`).join("")}</ul></div>`:""}${shared}
 ${trace.steps.length?`<h3>Step by step</h3><table class="finding-events trace-steps"><tbody>${trace.steps.map((step,index)=>`<tr class="trace-why"><td colspan="3">${step.step?`<b>${STEP_NAMES[step.step]||esc(step.step)}</b> · `:""}${esc(step.why)}${step.count>1?` · ${number(step.count,"time")} until ${esc(fmtInDisplayZone(step.last))}`:""}${step.signs.length?`<div>${step.signs.map(sign=>`<span class="badge">${esc(sign)}</span>`).join(" ")} ${techniques(step.techniques)}</div>`:""}</td></tr>${eventRow(step.event,repos,`t:${index}`)}`).join("")}</tbody></table>${trace.left_out?`<p class="sub">${number(trace.left_out,"less suspicious step")} left out.</p>`:""}`:""}
 ${trace.accounts.length?`<h3>Who else it reached</h3><table class="finding-files"><thead><tr><th>Account</th><th>What the logs show</th><th>First seen</th></tr></thead><tbody>${trace.accounts.map(({account,part,how,first})=>`<tr><td class="mono">${esc(account)}</td><td><b>${PART_NAMES[part]||esc(part)}</b><div class="sub">${esc(how)}</div></td><td>${first==null?"No certain time":esc(fmtInDisplayZone(first))}</td></tr>`).join("")}</tbody></table>`:""}
 ${trace.values.length?`<h3>What connects them</h3><table class="finding-files"><tbody>${trace.values.map(({kind,value,why,events},index)=>`<tr><td>${esc(KIND_NAMES[kind]||kind)}</td><td class="mono">${esc(value)}<div class="sub">${esc(why)} · ${number(events,"event")}</div></td><td class="finding-buttons">${indicatorKind(kind)?`<button type="button" data-trace-ioc="${index}">Add to IOCs</button>`:""}</td></tr>`).join("")}</tbody></table>`:""}`
}
function rulesHtml(){
 if(!library)return`<div class="sub">Loading…</div>`;
 const own=library.rules.filter(rule=>rule.own).length;
 return`<p>LogLens comes with ${number(library.rules.length-own,"rule")}, and with a few checks that compare several events, such as repeated failed sign-ins. You can add Sigma rules of your own or from <a href="https://github.com/SigmaHQ/sigma" target="_blank" rel="noopener">SigmaHQ</a>, as <code>.yml</code> files. They are kept in your settings folder and used in every case.</p>
 <p><label class="finding-upload">Add rule files <input type="file" id="rule-files" accept=".yml,.yaml" multiple></label></p>
 ${upload?`<div class="guide-unconfirmed" role="status">${number(upload.added,"file")} added.${upload.refused.length?`<ul>${upload.refused.map(({file,reason})=>`<li><b>${esc(file)}</b> was not added: ${esc(reason)}</li>`).join("")}</ul>`:""}</div>`:""}
 ${library.skipped.length?`<details open><summary>${number(library.skipped.length,"rule")} not in use</summary><ul>${library.skipped.map(({file,title,reason})=>`<li><b>${esc(title||file)}</b>: ${esc(reason)}</li>`).join("")}</ul></details>`:""}
 ${library.files.length?`<details open><summary>Your files (${library.files.length})</summary>${library.files.map(file=>`<div class="finding-line"><span class="mono">${esc(file)}</span><button type="button" data-rule-remove="${esc(file)}">Remove</button></div>`).join("")}</details>`:""}
 <details><summary>All rules</summary><table class="finding-files"><tbody>${library.rules.map(rule=>`<tr><td>${badge(rule.level)}</td><td><b>${esc(rule.title)}</b><div class="sub">${esc(rule.description)}</div></td><td class="sub">${esc(rule.author||"")}</td></tr>`).join("")}</tbody></table></details>`
}

function draw(){
 const box=pane();if(!box||!isOpen(caseId))return;
 const opened=new Set([...box.querySelectorAll("details[open]")].map(detailsKey)),known=new Set([...box.querySelectorAll("details")].map(detailsKey)),scroll=root.document.getElementById("panes").scrollTop;
 box.innerHTML=`<div class="findings-page"><p class="eyebrow">Findings</p><h2>What stands out in these logs</h2><p class="sub">Rules look through every log in this case, on this computer. A finding is a reason to look, not proof.</p>
 <section class="guide-card" id="trace-card"><h3>Trace back</h3><p>Start from something you know is bad. LogLens follows what it shares with other events to the likely start, and to the other accounts it reached.</p>
 <form id="trace-form" class="trace-form"><label>Type <select id="trace-kind"><option value="">Detect</option>${Object.entries(KIND_NAMES).map(([kind,label])=>`<option value="${kind}" ${kind==asked.kind?"selected":""}>${label}</option>`).join("")}</select></label><label class="trace-value">Account, address, link, file hash or app <input id="trace-value" type="text" value="${esc(asked.value)}" autocomplete="off" required></label><button class="pri" ${tracing?"disabled":""}>Trace back</button></form><div id="trace-result" aria-live="polite">${traceHtml()}</div></section>
 <div id="finding-list">${findingsHtml()}</div>${coverageHtml()}
 <details class="guide-card" id="finding-rules"><summary>Rules</summary>${rulesHtml()}</details></div>`;
 box.querySelectorAll("details").forEach(item=>{const key=detailsKey(item);if(known.has(key))item.open=opened.has(key)});
 root.document.getElementById("panes").scrollTop=scroll;
 connect(box)
}
const detailsKey=item=>item.id||(item.closest("[data-finding-place]")?.dataset.findingPlace??item.querySelector("summary").textContent.replace(/[\d,()]+/g,""));

/* The event that a button in a row stands for, with the note it gets on the timeline. */
function eventAt(place){
 const [from,a,b,c]=place.split(":");
 if(from=="t"){const step=trace.steps[a];return{event:step.event,repos:trace.repos,note:[step.why,...step.signs].join(". "),origin:traceOrigin()}}
 const finding=answer.findings[a];return{event:finding.subjects[b].events[c],repos:answer.repos,note:finding.title,origin:findingOrigin(finding,finding.subjects[b])}
}
function connect(box){
 const each=(selector,action)=>box.querySelectorAll(selector).forEach(button=>button.onclick=()=>action(button));
 each("[data-finding-show]",button=>{shown=button.dataset.findingShow;draw()});
 each("[data-finding-state]",button=>{
  const [finding,subject]=button.closest("[data-finding-place]").dataset.findingPlace.split(":"),state=button.dataset.findingState;
  C.findings=setReview(C.findings,answer.findings[finding],answer.findings[finding].subjects[subject],state,Date.now());
  dirty();draw();toast(state=="kept"?"Kept":state=="dismissed"?"Dismissed":"Back to review")
 });
 each("[data-finding-pin]",button=>{const {event,repos,note,origin}=eventAt(button.dataset.findingPin);if(pinEvent(event,repos,note,origin))toast("Pinned to timeline");draw()});
 each("[data-trace-ioc]",button=>{const {kind,value,why}=trace.values[button.dataset.traceIoc];toast(addIoc(indicatorKind(kind),value,why=="You asked about it"?"":why,"",traceOrigin())?"Added to IOCs":"Already in IOCs")});
 each("[data-rule-remove]",async button=>{
  if(!root.confirm(`Remove ${button.dataset.ruleRemove}? Its rules stop being used in every case.`))return;
  const response=await api("/rules/"+encodeURIComponent(button.dataset.ruleRemove),{method:"DELETE"});
  if(!response.ok)return toast("Could not remove the file: "+await response.text());
  upload=null;await Promise.all([loadRules(),loadFindings()])
 });
 const get=id=>root.document.getElementById(id);
 get("trace-form").onsubmit=event=>{
  event.preventDefault();const value=get("trace-value").value.trim();if(!value)return;
  const address=traceAddress(CID,get("trace-kind").value||guessKind(value),value);
  if(root.location.hash==address)runTrace(asked.kind,asked.value);else root.location.hash=address
 };
 if(get("trace-writeup"))get("trace-writeup").onclick=()=>{
  ensureResponseState();const line=startLine(trace,ts=>fmtUtc(ts)+" UTC"),manual=C.response_mode=="manual";
  const current=manual?(C.fields.attack_vector||"").split(/\r?\n/).filter(text=>text.trim()):(C.response_attributes.attack_vector||[]),next=mergeResponseAttributes(current,[line],false);
  if(next.length==current.length)return toast("Already in the write-up");
  if(manual)C.fields.attack_vector=next.join("\n");else C.response_attributes.attack_vector=next;
  markAdded("attack_vector",[line],traceOrigin());
  dirty();toast("Added to the write-up on the Overview tab")
 };
 if(get("trace-pin-all"))get("trace-pin-all").onclick=()=>{
  const added=trace.steps.filter((step,index)=>(index==0||step.signs.length)&&pinEvent(step.event,trace.repos,[step.why,...step.signs].join(". "),traceOrigin())).length;
  toast(added?`${number(added,"event")} pinned to timeline`:"Already on the timeline");draw()
 };
 if(get("rule-files"))get("rule-files").onchange=async event=>{
  const form=new FormData();[...event.target.files].forEach(file=>form.append("files",file));
  const response=await api("/rules",{method:"POST",body:form});
  if(!response.ok)return toast("Could not add the rules: "+await response.text());
  library=upload=await response.json();draw();await loadFindings()
 }
}

/* Opens the finding that something on another tab was added from. */
function showWanted(){
 if(!wantedFinding||!answer)return;
 const id=wantedFinding;wantedFinding="";
 for(const [at,finding] of answer.findings.entries())for(const [index,subject] of finding.subjects.entries()){
  if(reviewId(finding,subject)!=id)continue;
  shown=reviewOf(C.findings,finding,subject).state;draw();
  const place=pane().querySelector(`[data-finding-place="${at}:${index}"]`);
  for(let box=place.closest("details");box;box=box.parentElement.closest("details"))box.open=true;
  showPlace(place);return
 }
 toast("This finding is no longer listed. Its logs or its rule may have changed.")
}
async function loadFindings(){
 const id=CID,turn=++request;let next=null,error="";
 try{const response=await api(`/cases/${id}/findings`);if(!response.ok)throw Error(await response.text()||`The server answered ${response.status}.`);next=await response.json()}catch(problem){error=problem.message}
 if(turn!=request||!isOpen(id))return;
 const changed=failure!=error||JSON.stringify(next)!=JSON.stringify(answer);
 answer=next;failure=error;if(changed)draw();
 showWanted()
}
async function loadRules(){
 try{const response=await api("/rules");if(!response.ok)throw Error(await response.text());library=await response.json()}catch(error){toast("Could not read the rules: "+error.message);return}
 draw()
}
async function runTrace(kind,value){
 const id=CID,turn=++traceRequest;asked={kind,value};tracing=true;trace=null;traceFailure="";draw();
 let next=null,error="";
 try{const response=await api(`/cases/${id}/trace`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind,value})});if(!response.ok)throw Error(await response.text()||`The server answered ${response.status}.`);next=await response.json()}catch(problem){error=problem.message}
 if(turn!=traceRequest)return;
 tracing=false;trace=next;traceFailure=error;draw()
}
function rFindings(){
 if(caseId!=CID){caseId=CID;answer=null;failure="";trace=null;traceFailure="";tracing=false;traceRequest++;asked={kind:"",value:""};shown="open";upload=null}
 const wanted=new URLSearchParams(root.location.hash.split("?")[1]||""),value=wanted.get("value");wantedFinding=wanted.get("finding")||"";
 draw();loadFindings();if(!library)loadRules();
 if(value&&(value!=asked.value||wanted.get("kind")!=asked.kind)){root.document.getElementById("panes").scrollTop=0;runTrace(wanted.get("kind")||guessKind(value),value)}
}
Object.assign(root,{rFindings,runTrace,traceAddress})
})(globalThis);
