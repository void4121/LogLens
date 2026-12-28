/* The guided tour, started from the Workspace menu. It opens the same page at /tour, where every request goes to a
   workspace of its own with a made-up case (`src/tour.rs`), so it never touches a real one.
   To change what the tour says, edit STEPS. */
(root=>{
const IN_TOUR=typeof location!=="undefined"&&location.pathname=="/tour";
const API_ROOT=IN_TOUR?"/tour/api":"/api";

/* `at` is the page: a tab of the sample case, or an address that starts with "#". `on` is what to highlight.
   `open` is a name in OPENERS, for something that has to be opened first. `text` and `tip` are HTML. */
const STEPS=[
 {part:"Welcome",at:"#/",title:"Welcome to LogLens",text:"This tour walks through every part of LogLens with a made-up phishing case. You can click and type in it as you go. <b>Your own cases are not touched</b>, and nothing you do here is kept.",tip:"Use <b>Next</b> and <b>Back</b>, or pick a part from the list at the top of this box."},

 {part:"Dashboard",at:"#/",on:"#caselist",title:"Your cases",text:"The dashboard lists every case with its severity, status, lead and counts. Click a case to open it. <b>Archive</b> puts a finished case away without deleting it."},
 {part:"Dashboard",at:"#/",on:".dashboard-tabs",title:"Open, closed and archived",text:"Switch between open, closed and archived cases. A case moves to <b>Closed</b> when you change its status on the Overview tab."},
 {part:"Dashboard",at:"#/",on:"#gs",title:"Search every case",text:"Type an IP address, user, file hash or word to look through all cases at once, including their logs.",tip:"Try it: type <code>203.0.113.77</code>. It turns up in both sample cases."},
 {part:"Dashboard",at:"#/",on:".new-case-dialog",open:"newCase",title:"Start a case",text:"Choose <b>New case</b> on the dashboard. An <b>incident</b> is about containing and recovering, an <b>investigation</b> about finding out what happened. The playbook you pick fills in the first tasks and the intake questions."},
 {part:"Dashboard",at:"#/",on:"#dashboard-import",title:"Import a case",text:"If a coworker sent you a case as a <code>.zip</code> file, bring it in here. It comes with its logs, evidence and timeline."},

 {part:"Overview",at:"overview",on:"#tabs",open:"tabs",title:"Inside a case",text:"Each tab is one part of the work, from the first facts on <b>Overview</b> to the finished <b>Report</b>. Changes are saved as you type. The top of the page shows when that is done."},
 {part:"Overview",at:"overview",on:"#p-overview .grid",title:"Case details",text:"Record who reported it, who is affected, the status and the severity. The report uses these fields, and so do the log suggestions."},
 {part:"Overview",at:"overview",on:"[data-response-phase=analysis]",open:"writeup",title:"The write-up",text:"Write what you found and did, one point per line. <b>Assisted</b> offers suggestions for this type of incident, and <b>Manual</b> gives you plain text boxes. <b>Fill in from case details</b> drafts lines from what the case already has.",tip:"Replace the parts in <code>[brackets]</code> before you export."},
 {part:"Overview",at:"overview",on:"#ai-import-content",open:"aiImport",title:"AI import",text:"Turn notes, chats and tickets into case entries with the AI assistant you already use. Copy the prompt, paste the answer back, and tick what to add. LogLens sends nothing itself.",tip:"Pasting the prompt shares your notes with that assistant, so use one that your organization allows."},
 {part:"Overview",at:"overview",on:"#case-transfer-open",title:"Hand the case over",text:"<b>Case handoff</b> saves the whole case as one <code>.zip</code> file for someone else to import, with its logs and evidence."},
 {part:"Overview",at:"overview",on:"#linked-cases",title:"Linked cases",text:"Link cases that belong together. LogLens also lists other cases that share an indicator with this one. Here, the same IP address sent a fake invoice."},

 {part:"Tasks",at:"tasks",on:"#p-tasks",title:"Tasks",text:"The playbook gives you this list. Tick tasks as you finish them, drag them into another order, and add due dates and notes. Ticked tasks go into the report. Dates and notes stay internal.",tip:"<b>Add missing playbook tasks</b> brings back tasks that this case doesn't have."},

 {part:"Timeline",at:"timeline",on:"#timeline-list",title:"Timeline",text:"The story of the incident, in order. Entries come from logs you pinned, from your notes, or from what you typed. <b>Why is this meaningful?</b> tells the reader why an event matters."},
 {part:"Timeline",at:"timeline",on:"[data-duplicates=timeline]",title:"Possible duplicates",text:"When two entries look alike, LogLens shows them side by side. <b>Merge</b> them, delete one, or keep both. Nothing is removed without your click.",tip:"Try it: choose <b>Merge</b>, then <b>Undo</b>."},
 {part:"Timeline",at:"timeline",on:".timeline-add-panel",open:"addEvent",title:"Add an event yourself",text:"Use this for things that aren't in a log, such as a phone call or a password reset."},
 {part:"Timeline",at:"timeline",on:".timeline-toolbar",title:"Order, filter and time zone",text:"Search the timeline, show only some kinds of entries, or switch the times between UTC, Eastern and your local time. Reports always use UTC."},

 {part:"Logs",at:"logs",on:".log-sidebar-data",open:"logData",title:"Import logs",text:"Drop files here, or click to browse. LogLens reads CSV, Excel, JSON, XML, Windows event logs and plain text, and recognizes many products by itself. If it doesn't know a file, <b>Match the columns of a file</b> lets you say which column is which."},
 {part:"Logs",at:"logs",on:"#log-file-zones",open:"logData",title:"Time zones",text:"Some exports leave out the time zone, like the door badge log here. LogLens marks those times as <b>unknown</b> until you choose the zone, and then moves the events and their timeline entries."},
 {part:"Logs",at:"logs",on:"#guide-content",open:"logGuide",title:"Log guide",text:"Not sure what to ask for? Tick the tools in use, and the guide lists which logs to pull, for whom, for which dates and how to export them. <b>Add request</b> keeps track of what has arrived.",tip:"<b>Pull next</b> suggests logs that are still missing whenever you find something new."},
 {part:"Logs",at:"logs",on:"#chart",title:"The chart",text:"Shows when things happened. Click a bar or drag across the chart to zoom in on that time. <b>Clear filters</b> brings everything back."},
 {part:"Logs",at:"logs",on:".log-search-row",title:"Search the logs",text:"Looks in every field of every event in this set of logs.",tip:"Try it: search for <code>203.0.113.77</code>, the attacker's address."},
 {part:"Logs",at:"logs",on:"#log-sidebar-facets",open:"logFields",title:"Filter by value",text:"The most common users, addresses and event names, with counts. Tick some to see only those events. You can add any other field from your logs with the search box above."},
 {part:"Logs",at:"logs",on:"#log-exclusion-drawer",open:"filters",title:"More filters",text:"Build rules such as “contains” or “does not equal”, or switch to <b>Manual</b> and type patterns to include or exclude."},
 {part:"Logs",at:"logs",on:"#tbl",title:"The events",text:"Click an event for its details. Drag the headers to reorder the columns, or choose others with the <b>⋮</b> button. <b>Pinned only</b> shows what is already on the timeline.",tip:"Below the list, <b>Pin all shown</b> adds a whole page to the timeline, and <b>AI handoff</b> makes a prompt from these events."},
 {part:"Logs",at:"logs",on:"#detail",open:"event",title:"One event",text:"Everything the log said. From here you can <b>pin it to the timeline</b>, save its IP address or user as an indicator, tag a MITRE ATT&CK technique, or use <b>Only this</b> and <b>Hide</b> to filter by a value.",tip:"The arrow keys move to the next and previous event."},
 {part:"Logs",at:"logs",on:".log-repo-control",open:"logData",title:"Separate sets of logs",text:"New files join the current set. Choose <b>Manage</b> to save it under a name and start an empty one, so that unrelated logs stay apart. <b>Export CSV</b>, at the top of this panel, saves the events that match your filters."},

 {part:"Findings",at:"findings",on:"#finding-list",open:"findings",title:"What stands out",text:"Rules look through every log in the case and list what is worth a look, the worst first. Click one to open it. <b>Keep</b> what matters and <b>Dismiss</b> what is normal. <b>Exclude</b> leaves out a source you trust, such as your office's address.",tip:"Findings go into the timeline only when you choose <b>Pin to timeline</b>."},
 {part:"Findings",at:"findings",on:"#trace-card",open:"trace",title:"Trace back",text:"Start from something you know is bad, here the attacker's address. LogLens follows it to the <b>likely start</b>, step by step, and lists the other accounts it reached. It also says what your logs can't show."},
 {part:"Findings",at:"findings",on:"#finding-coverage",open:"coverage",title:"What was checked",text:"Some files can be checked better than others. This lists each file, how LogLens read it and what limits the result.",tip:"<b>Detection rules</b>, below it, opens the list of every rule."},

 {part:"IOCs",at:"iocs",on:".ioc-results:not(.observed-entities)",title:"Indicators",text:"The IP addresses, accounts, domains and files that matter in this case. Paste a list to add several at once. The note you write on one also goes into the report."},
 {part:"IOCs",at:"iocs",on:".ioc-check-panel",title:"Look them up",text:"Checks indicators with VirusTotal, AbuseIPDB and AlienVault OTX, once you have added your keys. It only runs when you start it, and results are saved with the case. Lookups are off in the tour."},
 {part:"IOCs",at:"iocs",on:"[data-next-logs]:not([hidden])",title:"Logs to pull",text:"When an indicator points to a log you don't have yet, this button says which one, who to ask for and why."},
 {part:"IOCs",at:"iocs",on:"#observed-entities",title:"Observed entities",text:"Values you saved from an event that aren't indicators yet, such as a device name. You can turn one into an indicator later."},
 {part:"IOCs",at:"iocs",on:".ioc-summary",title:"All indicators in one place",text:"Every indicator by type, ready to copy into a block list, ticket or message."},

 {part:"Graph",at:"graph",on:"#gwrap",open:"network",title:"Graph",text:"Shows who and what appears together in the logs. Filled dots are indicators and hollow ones were only seen in the logs. Drag to move a dot, scroll to zoom, and click one to see its connections. Untick a kind under <b>Graph controls</b> to hide it."},
 {part:"Graph",at:"graph",on:"#gtoolbar",title:"Five views",text:"Switch from the network to one entity and its neighbors, <b>How it spread</b> from account to account, traffic from source to destination, or a map. <b>Capture graph for report</b> saves the current view as evidence."},
 {part:"Graph",at:"graph",on:"#gwrap",open:"map",title:"IP locations",text:"The map works offline. For city estimates, install the free GeoLite2 database under <b>Workspace → API keys</b>. Locations are estimates and often show a provider or VPN, not the person."},

 {part:"Evidence",at:"evidence",on:"#edrop",title:"Add evidence",text:"Drop screenshots, emails and other files here. LogLens records a SHA-256 hash of each file, and warns you if the file ever changes."},
 {part:"Evidence",at:"evidence",on:".evidence-table-wrap",title:"What goes in the report",text:"Pictures appear in the report with the title and caption you give them. Untick <b>In report</b> to leave a file out."},

 {part:"Report",at:"report",on:".report-sections",title:"Edit the report",text:"Open a section to edit it, or jump to it from the list on the left. Green is reviewed, orange has changed since. These are the same details as on the other tabs, so you never type anything twice."},
 {part:"Report",at:"report",on:".report-preview-panel",open:"preview",title:"Live preview",text:"Turn it on with the eye button. It shows the report as you edit. <b>Not provided</b> marks what is still missing."},
 {part:"Report",at:"report",on:".report-qa-panel",open:"review",title:"Review and finalize",text:"Mark each section as reviewed, then finalize the report. If something changes afterwards, LogLens tells you to review that section again."},
 {part:"Report",at:"report",on:".report-export",title:"Export to Word",text:"Saves a Word document that you can still edit. To use your own header and logo, save a Word file named <code>ir_template.docx</code> in the settings folder."},

 {part:"Audit",at:"overview",on:"#case-audit-content",open:"audit",title:"What changed",text:"Every change to the case, the newest first, with the account and computer it was made on. Open it from any tab. <b>Go to change</b> opens the place, and <b>Undo</b> puts back what was there before. This helps when you pick up a case from someone else.",tip:"LogLens has no sign-in, so this shows which computer was used, not who was at it."},

 {part:"Notes",at:"overview",on:"#notes-content",open:"notes",title:"Investigator notes",text:"A working journal that you can open from any tab, with the page icon at the end of the tabs. They stay out of the report. <b>Add to timeline</b> copies one to the timeline.",tip:"<b>Ctrl+Enter</b> adds the note."},

 {part:"Across cases",at:"#/ioc-registry",on:"#v-play .global-page",title:"IOC Registry",text:"Every indicator from every case, with the cases it was seen in. Click one to classify it, set your confidence and add tags. Open it with the fingerprint icon at the top."},
 {part:"Across cases",at:"#/knowledge-base",on:".knowledge-layout",title:"Knowledge Base",text:"Pages for what your team wants to keep, such as procedures and contacts. Sort them into folders and export them to Word. Open it with the book icon at the top."},
 {part:"Across cases",at:"#/detection-rules",on:"#rules-list",title:"Detection rules",text:"Every rule that looks through your logs. Open one to read exactly what it checks, or turn it off. <b>Write a rule</b> has a guide, a prompt for your AI assistant and links to learn more. Open this page from the Workspace menu."},
 {part:"Across cases",at:"#/playbooks",on:".playbook-layout",title:"Playbooks",text:"What each type of case starts with: its tasks, intake questions and suggested wording. Edit them, add your own, or share them with your team."},

 {part:"Settings",at:"#/",on:"#time-zone-display",title:"The clock",text:"Click it to switch every time in LogLens between UTC, Eastern and local."},
 {part:"Settings",at:"#/",on:"#workspace-menu",open:"menu",title:"Workspace menu",text:"Find the settings here: how LogLens looks, API keys, the data folder and playbooks."},
 {part:"Settings",at:"#/personalization",on:"#personalization",title:"Personalization",text:"Choose a theme and page width, and have the case tabs in a row or in a menu on the left. <b>You can start this tour again from here</b> at any time."},
 {part:"Settings",at:"#/configuration/api",on:"#v-config .settings-content",title:"API keys",text:"Add keys for lookups and for the detailed map. They are stored on your computer and never shown again."},
 {part:"Settings",at:"#/configuration/data",on:"#v-config .settings-content",title:"Data folder",text:"See where your cases are kept, or choose a shared folder so that several people can work on them. If two people change the same case, LogLens combines their changes. In the tour, this shows the temporary folder of the sample."},

 {part:"Finish",at:"overview",title:"That's the tour",text:"You can stay and try things out in the sample case for as long as you like. When you go back, LogLens removes the sample and returns you to where you were.",tip:"The <a href=\"https://github.com/void4121/LogLens/blob/main/docs/guide.md\" target=\"_blank\" rel=\"noopener\">user guide</a> has more detail on each part."}
];

const element=id=>document.getElementById(id);
const pause=ms=>new Promise(done=>setTimeout(done,ms));
/* Each is tried again until it answers true, because a tab may still be loading. Each must be safe to repeat. */
const OPENERS={
 newCase(){if(element("modal").classList.contains("hide"))openNewCase();return true},
 writeup(){const phase=document.querySelector("[data-response-phase=analysis]");if(phase)phase.open=true;return!!phase},
 aiImport(){if(!element("ai-import-open"))return false;if(!element("ai-import").open)openAiImport();return true},
 addEvent(){const panel=document.querySelector(".timeline-add-panel");if(panel)panel.open=true;return!!panel},
 logData(){return logPanel("data")},
 logFields(){return logPanel()},
 logGuide(){if(!logsReady())return false;if(!element("guide-dialog").open)openLogGuide();return true},
 filters(){if(!logsReady())return false;logExclusionsOpen=true;syncLogExclusionDrawer();return true},
 event(){if(!logsReady())return false;const event=D.events.find(event=>event.event=="New-InboxRule")||D.events[0];if(event)show(event.id);return true},
 findings(){clearTrace();return!!element("finding-list")},
 coverage(){clearTrace();const files=element("finding-coverage");if(files)files.open=true;return!!files},
 trace(){
  if(!element("trace-form"))return false;
  if(!element("trace-value").value){runTrace("ip","203.0.113.77");return false}
  return!!document.querySelector(".trace-start")
 },
 network(){return graphView("network")},
 map(){return graphView("locations")},
 preview(){if(!element("report-preview-toggle"))return false;if(!reportPreviewOn)showReportPreview(true);return true},
 tabs(){if(!element("tabs").children.length)return false;if(document.body.dataset.menu=="side")openCaseMenu(true);return true},
 review(){const panel=document.querySelector(".report-qa-panel");if(panel)panel.open=true;return!!panel},
 notes(){if(!element("case-notes-open"))return false;if(!element("case-notes-dialog").open)openCaseNotes();return true},
 audit(){if(!element("case-audit-open"))return false;if(!element("case-audit-dialog").open)openAudit();return!!element("audit-list")},
 menu(){if(element("workspace-menu").hidden)element("workspace-menu-button").click();return true}
};
const logsReady=()=>TAB=="logs"&&!!D?.events?.length;
function logPanel(section){
 if(!logsReady())return false;
 if(!element("log-sidebar").getClientRects().length||element("log-sidebar").getAttribute("aria-hidden")=="true")element("log-sidebar-open").click();
 if(section&&logHiddenSections.has(section)){logHiddenSections.delete(section);syncLogSidebarSections()}
 return true
}
function graphView(view){if(!element("gview"))return false;if(element("gview").value!=view){element("gview").value=view;element("gview").onchange({target:element("gview")})}return true}
/* Closes what an earlier step or the visitor opened. */
function closeOpened(){
 document.querySelectorAll("dialog[open]").forEach(dialog=>dialog.close());
 element("modal").classList.add("hide");
 if(!element("workspace-menu").hidden)element("workspace-menu-button").click();
 if(element("tabs").classList.contains("open"))openCaseMenu(false);
 if(reportPreviewOn&&element("report-preview-toggle"))showReportPreview(false);
 if(element("detail").classList.contains("open"))closeDetail();
 if(logExclusionsOpen){logExclusionsOpen=false;syncLogExclusionDrawer()}
}

const CASE_KEY="ll-tour-case",STEP_KEY="ll-tour-step",RETURN_KEY="ll-tour-return";
const kept=key=>{try{return sessionStorage.getItem(key)||""}catch(error){return""}};
const keep=(key,value)=>{try{sessionStorage.setItem(key,value)}catch(error){/* the tour then starts over after a reload */}};

/* Choices made in the tour, such as log columns, must not change the real ones. Only the appearance is shared. */
function separateStorage(){
 const real=window.localStorage,own=new Map(),shared=key=>["ll-theme","ll-layout","ll-menu","ll-background"].includes(key);
 Object.defineProperty(window,"localStorage",{configurable:true,value:{
  getItem:key=>shared(key)?real.getItem(key):own.get(key)??null,
  setItem:(key,value)=>shared(key)?real.setItem(key,value):void own.set(key,String(value)),
  removeItem:key=>shared(key)?real.removeItem(key):void own.delete(key)
 }})
}

async function send(path,method,body,headers={}){
 const form=body instanceof FormData,response=await fetch(API_ROOT+path,{method,headers:form||body===undefined?headers:{"Content-Type":"application/json",...headers},body:form||body===undefined?body:JSON.stringify(body)});
 if(!response.ok)throw Error(await response.text()||`${path} answered ${response.status}.`);
 return response
}
const tag=response=>response.headers.get("ETag");
/* A stand-in for a screenshot of the reported message. */
function samplePicture(){
 const canvas=document.createElement("canvas");canvas.width=900;canvas.height=420;const ink=canvas.getContext("2d");
 ink.fillStyle="#f4f6f9";ink.fillRect(0,0,900,420);ink.fillStyle="#fff";ink.fillRect(40,40,820,340);
 ink.fillStyle="#1b2430";ink.font="600 28px sans-serif";ink.fillText("Updated invoice attached",70,95);
 ink.fillStyle="#5d6b7e";ink.font="18px sans-serif";ink.fillText("From: billing@login-example.net",70,130);ink.fillText("To: maria.lopez@example.org",70,156);
 ink.fillStyle="#1b2430";ink.font="20px sans-serif";ink.fillText("Please sign in to view the corrected invoice before Friday.",70,215);
 ink.fillStyle="#1a6fd6";ink.fillRect(70,250,190,50);ink.fillStyle="#fff";ink.font="600 20px sans-serif";ink.fillText("View invoice",105,282);
 return new Promise(done=>canvas.toBlob(done,"image/png"))
}
async function createCase({title,category,severity,owner,done=0,...content}){
 const playbook=CATS[category]||CATS.other;
 const {id}=await(await send("/cases","POST",{title,mode:"incident",owner,severity,reference:"",description:"",category,category_label:playbook.label,intake:(playbook.intake||[]).map(([key,label])=>({key,label})),checklist:playbook.checklist||[]})).json();
 await editCase(id,saved=>{const {fields,...rest}=content;Object.assign(saved.fields,fields);Object.assign(saved,rest);saved.checklist.slice(0,done).forEach(task=>{task.done=true})});
 return id
}
async function sampleExists(){const id=kept(CASE_KEY);return!!id&&(await fetch(`${API_ROOT}/cases/${id}`)).ok}
async function editCase(id,edit){const response=await send("/cases/"+id,"GET"),saved=await response.json();edit(saved);await send("/cases/"+id,"PUT",saved,{"If-Match":tag(response)})}
async function createSample(){
 await send("/workspace","POST");
 const sample=tourSample(Date.now());
 await createCase(sample.other);
 await pause(5); // case IDs come from the time
 const id=await createCase(sample.main);
 for(const [name,text] of sample.logs){const form=new FormData();form.append("file",new Blob([text]),name);await send(`/cases/${id}/upload`,"POST",form)}
 const {events}=await(await send(`/cases/${id}/query?limit=2000&q=${encodeURIComponent(sample.search)}`,"GET")).json();
 events.sort((a,b)=>a.ts-b.ts);
 await editCase(id,saved=>{saved.timeline=sample.timeline.map(({find,...entry},index)=>{
  const event=find&&events.find(find);
  return event?{id:"tour-"+index,ts:event.ts,ip:event.ip,detail:event.summary||event.event,source:event.source,ev:event.id,repo:"default",...entry}:{id:"tour-"+index,ts:null,source:"manual",...entry}})});
 const form=new FormData();form.append("by",sample.main.owner);form.append("note","The message that Maria reported");form.append("files",await samplePicture(),"reported-message.png");
 await send(`/cases/${id}/evidence`,"POST",form);
 await send("/ioc-registry","PUT",{records:sample.registry});
 await send("/knowledge-base","PUT",sample.knowledge,{"If-Match":tag(await send("/knowledge-base","GET"))});
 keep(CASE_KEY,id);keep(STEP_KEY,"0")
}

/* ---------- on screen ---------- */
let current=0,run=0,card=null,light=null,shownStep=null;
const target=()=>{
 if(!shownStep?.on)return null;
 return[...document.querySelectorAll(shownStep.on)].find(found=>found.getClientRects().length&&found.getBoundingClientRect().height>0)||null
};
const address=step=>step.at.startsWith("#")?step.at:`#/case/${kept(CASE_KEY)}/${step.at}`;

function build(){
 light=document.createElement("div");light.id="tour-light";light.hidden=true;
 card=document.createElement("section");card.id="tour-card";card.hidden=true;card.tabIndex=-1;card.setAttribute("role","dialog");card.setAttribute("aria-labelledby","tour-title");
 card.innerHTML=`<div class="tour-top"><select id="tour-part" aria-label="Part of the tour">${[...new Set(STEPS.map(step=>step.part))].map(part=>`<option>${part}</option>`).join("")}</select><span class="sub" id="tour-count"></span><button type="button" id="tour-hide" title="Hide the tour and look around" aria-label="Hide the tour">×</button></div>
  <div id="tour-body" aria-live="polite"><h2 id="tour-title"></h2><p id="tour-text"></p><p id="tour-tip" class="sub"></p></div>
  <div class="tour-actions"><button type="button" id="tour-leave">End tour</button><span></span><button type="button" id="tour-back">Back</button><button type="button" class="pri" id="tour-next">Next</button></div>`;
 document.body.append(light,card);
 const bar=document.createElement("div");bar.id="tour-bar";
 bar.innerHTML=`<span><b>Guided tour.</b> This is a made-up case. Nothing here is kept, and your own cases are not touched.</span><button type="button" id="tour-continue">Continue the tour</button><button type="button" id="tour-exit">Back to my cases</button>`;
 document.querySelector("header").after(bar);
 element("tour-part").onchange=event=>go(STEPS.findIndex(step=>step.part==event.target.value));
 element("tour-hide").onclick=hide;element("tour-continue").onclick=()=>go(current);
 element("tour-back").onclick=()=>go(current-1);element("tour-next").onclick=()=>current==STEPS.length-1?hide():go(current+1);
 element("tour-leave").onclick=element("tour-exit").onclick=leave;
 /* The page closes menus and moves between events on clicks and keys, which must not happen from this box. */
 card.addEventListener("click",event=>event.stopPropagation());
 card.addEventListener("keydown",event=>{
  event.stopPropagation();if(event.target.tagName=="SELECT")return;
  if(event.key=="ArrowRight"&&current<STEPS.length-1)go(current+1);
  else if(event.key=="ArrowLeft"&&current)go(current-1);
  else if(event.key=="Escape")hide() // the browser also closes an open window
 })
}
function hide(){run++;shownStep=null;card.hidden=light.hidden=true;document.body.append(light,card);element("tour-continue").hidden=false;element("tour-continue").focus()}

async function go(index){
 const mine=++run,step=STEPS[current=Math.max(0,Math.min(STEPS.length-1,index))];
 keep(STEP_KEY,String(current));
 closeOpened();shownStep=null;light.hidden=true;
 if(!step.at.startsWith("#")&&CID!=kept(CASE_KEY)&&!await sampleExists()){toast("The sample case was deleted, so it is being made again.");await createSample();keep(STEP_KEY,String(current));if(mine!=run)return}
 if(location.hash!=address(step)){location.hash=address(step);await pause(0)}
 /* Wait until the tab is drawn. A part that never shows is explained without the highlight. */
 let opened=!step.open;
 for(let tries=0;tries<100;tries++){
  if(mine!=run)return;
  if(shownHash==address(step)&&(step.at.startsWith("#")||C&&TAB==step.at&&element("p-"+TAB).classList.contains("on"))){
   if(!opened)opened=OPENERS[step.open]();
   shownStep=step;if(opened&&(!step.on||target()))break
  }
  await pause(50)
 }
 if(mine!=run)return;
 shownStep=step;
 const part=STEPS.filter(other=>other.part==step.part);
 element("tour-part").value=step.part;element("tour-count").textContent=`${current+1} of ${STEPS.length}`;
 element("tour-title").textContent=step.title;element("tour-text").innerHTML=step.text;element("tour-tip").innerHTML=step.tip||"";element("tour-tip").hidden=!step.tip;
 element("tour-back").disabled=!current;element("tour-next").textContent=current==STEPS.length-1?"Look around":current?"Next":"Start";
 element("tour-continue").hidden=true;card.hidden=false;
 const found=target();
 if(found)found.scrollIntoView({block:found.getBoundingClientRect().height>innerHeight*.6?"start":"center",inline:"nearest"});
 follow(mine);card.focus({preventScroll:true})
}
/* Keeps the box beside what it describes while the page scrolls, loads or is drawn again. */
function follow(mine){
 if(mine!=run)return;
 const dialogs=document.querySelectorAll("dialog[open]"),host=dialogs[dialogs.length-1]||document.body;
 if(card.parentElement!=host){const focused=card.contains(document.activeElement);host.append(light,card);if(focused)card.focus({preventScroll:true})}
 const found=target(),box=found?.getBoundingClientRect(),view={width:document.documentElement.clientWidth,height:innerHeight};
 const place=tourPlace(box&&{left:box.left,top:box.top,right:box.right,bottom:box.bottom},view,{width:card.offsetWidth,height:card.offsetHeight});
 light.hidden=!place.light;
 if(place.light)Object.assign(light.style,{left:place.light.left+"px",top:place.light.top+"px",width:place.light.width+"px",height:place.light.height+"px"});
 card.style.left=place.left+"px";card.style.top=place.top+"px";
 requestAnimationFrame(()=>follow(mine))
}
/* Where the highlight and the box go. The box takes the first side with room, or a corner of what it describes. */
function tourPlace(box,view,size){
 const edge=12,gap=14,fit=(value,length,limit)=>Math.max(edge,Math.min(value,limit-length-edge));
 const seen=box&&{left:Math.max(4,box.left-6),top:Math.max(4,box.top-6),right:Math.min(view.width-4,box.right+6),bottom:Math.min(view.height-4,box.bottom+6)};
 if(!seen||seen.right<=seen.left||seen.bottom<=seen.top)return{light:null,left:Math.max(edge,(view.width-size.width)/2),top:Math.max(edge,(view.height-size.height)/2)};
 const light={left:seen.left,top:seen.top,width:seen.right-seen.left,height:seen.bottom-seen.top};
 const beside=fit(seen.top,size.height,view.height),along=fit(seen.left,size.width,view.width);
 if(seen.right+gap+size.width+edge<=view.width)return{light,left:seen.right+gap,top:beside};
 if(seen.left-gap-size.width>=edge)return{light,left:seen.left-gap-size.width,top:beside};
 if(seen.bottom+gap+size.height+edge<=view.height)return{light,left:along,top:seen.bottom+gap};
 if(seen.top-gap-size.height>=edge)return{light,left:along,top:seen.top-gap-size.height};
 return{light,left:fit(seen.right-size.width-gap,size.width,view.width),top:fit(seen.bottom-size.height-gap,size.height,view.height)}
}

async function leave(){
 run++;discardUnsaved();
 /* The files are also cleared when the next tour starts, so a failure here is not worth stopping for. */
 try{await send("/workspace","DELETE")}catch(error){console.warn("Could not remove the sample case:",error)}
 const back=kept(RETURN_KEY);
 try{[CASE_KEY,STEP_KEY,RETURN_KEY].forEach(key=>sessionStorage.removeItem(key))}catch(error){/* nothing was kept */}
 location.replace("/"+(back||"#/"))
}
/* From the real workspace: save, then remember where to come back to. */
async function startTour(){
 if(IN_TOUR){go(0);return}
 try{await flush();await flushKnowledgeBase()}catch(error){toast("Save your changes before starting the tour: "+error.message);return}
 keep(RETURN_KEY,location.hash);keep(CASE_KEY,"");location.href="/tour"
}
/* Before the page is drawn: make the sample, unless this is a reload in the middle of the tour. */
async function tourReady(){
 document.addEventListener("click",event=>{if(event.target.closest("[data-tour-start]"))startTour()});
 if(!IN_TOUR)return;
 document.title="LogLens: guided tour";
 build();
 if(await sampleExists())return;
 toast("Preparing the sample case…");
 await createSample();element("toast").style.display="none";
 if(location.hash&&location.hash!="#/")history.replaceState(null,"","#/")
}
function tourOpen(){if(IN_TOUR)return go(Number(kept(STEP_KEY))||0)}

const exported={API_ROOT,TOUR_STEPS:STEPS,TOUR_OPENERS:Object.keys(OPENERS),tourPlace,tourReady,tourOpen};
if(typeof module!=="undefined"&&module.exports)module.exports=exported;else{Object.assign(root,exported);if(IN_TOUR)separateStorage()}
})(globalThis);
