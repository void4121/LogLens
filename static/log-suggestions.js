"use strict";
/* Suggests which logs to pull next, from the case's indicators and what its logs already hold.
   The rules are fixed: no AI is used, and nothing leaves this computer. `src/log_coverage.rs` reads the logs. */
(root=>{
const inNode=typeof module!=="undefined"&&module.exports;
const {guideTools,isSuggested,suggestedDates,addDays}=inNode?require("./log-guide.js"):root;
const {refang}=inNode?require("./duplicates.js"):root;

const DAY=86400000;
/* Days to pull before and after the times when an indicator was seen. */
const MARGIN=7;
/* A log with at least this many other accounts was probably exported for everyone. */
const WIDE_EXPORT=3;
const SEARCHABLE=["ip","user","domain","url","hash"];
const ACCOUNT_FIELDS=["comp_user","victim","host_user","subject"];
const clean=value=>refang(value).trim().toLowerCase();
const same=(a,b)=>a.kind===b.kind&&a.value===b.value;
const plural=(count,word)=>`${count.toLocaleString("en-US")} ${word}${count===1?"":"s"}`;
const dayOf=ts=>new Date(ts).toISOString().slice(0,10);
const shortDay=day=>new Date(day+"T00:00:00Z").toLocaleDateString("en-US",{month:"short",day:"numeric",timeZone:"UTC"});
const between=({first,last})=>first==null?"":dayOf(first)===dayOf(last)?` on ${shortDay(dayOf(first))}`:` from ${shortDay(dayOf(first))} to ${shortDay(dayOf(last))}`;
/* The first and last time in a list of spans. Spans without a time are left out. */
function joinSpans(spans){
 const timed=spans.filter(span=>span.first!=null);
 return{events:spans.reduce((sum,span)=>sum+span.events,0),first:timed.length?Math.min(...timed.map(span=>span.first)):null,last:timed.length?Math.max(...timed.map(span=>span.last)):null}
}
/* Addresses inside a network mean nothing to a cloud service. */
const isPrivate=ip=>/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/.test(ip);
/* Whether a text names this value, and not only a longer one. */
function names(text,value){
 const hay=clean(text);
 for(let at=hay.indexOf(value);at>=0;at=hay.indexOf(value,at+1))
  if(!/[\p{L}\p{N}_-]$|[\p{L}\p{N}]\.$/u.test(hay.slice(0,at))&&!/^[\p{L}\p{N}_-]|^\.[\p{L}\p{N}]/u.test(hay.slice(at+value.length)))return true;
 return false
}

/* What to look for: the IOCs, and accounts written in the case details. */
function caseIndicators(kase,extra=[]){
 const written=ACCOUNT_FIELDS.flatMap(field=>String(kase.fields?.[field]||"").split(/[\r\n;,]+/)).map(clean).filter(value=>/^[^\s@]+@[^\s@]+$|^[^\s\\]+\\[^\s\\]+$/.test(value)).map(value=>({kind:"user",value}));
 const all=[...extra,...(kase.iocs||[]),...written].map(({kind,value})=>({kind,value:clean(value)})).filter(({kind,value})=>value&&SEARCHABLE.includes(kind));
 return all.filter((item,index)=>all.findIndex(other=>same(item,other))===index).slice(0,500)
}

const holds=({read},group)=>!!read&&read.type===group.type&&(!read.event||read.event.test(group.event))&&(!read.file||read.file.test(group.file));
/* The tools to suggest from: the ticked ones, and any whose logs are in the case. */
function toolsInUse(guide,groups){
 const {first,more}=guideTools(guide.custom||[]);
 return[...first,...more].filter(tool=>(guide.tools||[]).includes(tool.id)||tool.logs.some(log=>groups.some(group=>holds(log,group))))
}

/* Whether a request already asks for this. One without dates is taken to cover every date. */
function isAsked(requests,{kind,value},seen){
 return requests.some(({targets,from,to})=>{
  const text=String(targets||"").trim(),everyone=/^(everyone(?! who)|every account|all (users|accounts))/i.test(text),recipients=/^everyone who/i.test(text)&&["domain","url"].includes(kind);
  if(!everyone&&!recipients&&!names(text,value))return false;
  return seen.first==null||(!from||from<=dayOf(seen.first))&&(!to||to>=dayOf(seen.last))
 })
}

/* What one log is missing for one indicator. Null when nothing is. `score` puts the strongest leads first. */
function missing({tool,log,item,groups,coverage,here}){
 const {kind,value}=item,inLog=groups.filter(({group})=>holds(log,group)),places=new Set(inLog.map(({index})=>index));
 const own=kind==="user"?coverage.accounts.filter(entry=>entry.account===value):[];
 const mentions=coverage.mentions.filter(entry=>entry.kind===kind&&entry.value===value);
 const asActor=kind==="user"&&log.who!=="recipients";
 const spots=(asActor?own.map(({group,all})=>({group,span:all})):mentions).filter(({group})=>places.has(group));
 if(!inLog.length){
  // An export with every kind of event can show that nothing of this kind happened.
  const other=tool.oneExport&&(asActor?own:mentions).some(({group})=>tool.logs.some(log=>holds(log,groups[group].group)));
  return other?{state:"none-of-kind",score:0,text:""}:{state:log.read?"missing":"unreadable",score:1,text:""}
 }
 if(!spots.length)return{state:"present",score:2,text:"nothing in this log yet"};
 if(asActor){
  const mine=own.filter(({group})=>places.has(group)),all=joinSpans(mine.map(entry=>entry.all)),suspect=joinSpans(mine.map(entry=>entry.suspect));
  if(all.events===suspect.events)return{state:"present",score:3,text:`this log only has ${plural(all.events,"event")}, all from an address being looked into, so the rest of their activity may be missing`}
 }
 if(kind==="ip"&&log.who!=="network"){
  const accounts=new Set(mentions.filter(({group})=>places.has(group)).flatMap(entry=>entry.accounts)),others=Math.max(...inLog.map(({group})=>group.others));
  if(accounts.size===1&&others<WIDE_EXPORT)return{state:"present",score:2,text:`only seen here with ${[...accounts][0]}. Search it for every account`}
 }
 if(log.sparse||here.first==null)return null;
 // Dates are compared with the files that name the indicator. Another file may have been pulled for someone else.
 const files=new Set(spots.map(({group})=>groups[group].group.file)),range=joinSpans(groups.filter(({group})=>files.has(group.file)&&(tool.oneExport?tool.logs.some(log=>holds(log,group)):holds(log,group))).map(({group})=>group.span));
 if(range.first==null)return null;
 if(here.first<range.first-DAY)return{state:"dates",edge:"before",score:3,text:`already active${between({first:here.first,last:here.first})}, but this log starts on ${shortDay(dayOf(range.first))}`,from:addDays(dayOf(here.first),-MARGIN),to:dayOf(range.first)};
 if(here.last>range.last+DAY)return{state:"dates",edge:"after",score:3,text:`still active${between({first:here.last,last:here.last})}, but this log ends on ${shortDay(dayOf(range.last))}`,from:dayOf(range.last),to:addDays(dayOf(here.last),MARGIN)};
 return null
}

const STATES={
 missing:"This log isn't in the case yet.",
 unreadable:"LogLens can't recognize this log among imported files, so it goes by your requests.",
 "none-of-kind":"The export in this case has no events of this kind. If it was made with every activity, choose Not needed.",
 present:"This log is in the case, but may not cover everything below.",
 dates:"This log is in the case, but doesn't reach far enough."
};
const TARGET=(kind,log)=>kind==="ip"&&log.who!=="network"?" (search every account)":"";

/* Returns {cards, hidden, tools, indicators, shared, unmatched}. `only` limits the cards to one indicator and the accounts
   it leads to. `coverage` is the answer of /log-coverage for `caseIndicators(kase, extra)`. */
function suggestLogs(kase,coverage,{today,extra=[],only=null}){
 const guide=kase.log_guide||{},category=kase.category||"phishing",notNeeded=new Set(guide.not_needed||[]);
 const groups=coverage.groups.map((group,index)=>({group,index})),tools=toolsInUse(guide,coverage.groups);
 const known=caseIndicators(kase,extra),focus=only&&{kind:only.kind,value:clean(only.value)};
 // Accounts that an indicator's address leads to, which nobody has written down yet.
 const found=new Map();
 for(const use of coverage.used_by)if(!known.some(item=>same(item,{kind:"user",value:use.account})))found.set(use.account,[...(found.get(use.account)||[]),use]);
 const items=[...[...found].map(([value,uses])=>({kind:"user",value,uses})),...known]
  .filter(item=>!focus||same(item,focus)||focus.kind==="ip"&&coverage.used_by.some(use=>use.ip===focus.value&&item.kind==="user"&&use.account===item.value));
 const seenAt=({kind,value})=>joinSpans([
  ...(kind==="user"?coverage.accounts.filter(entry=>entry.account===value).map(entry=>entry.suspect):coverage.mentions.filter(entry=>entry.kind===kind&&entry.value===value).map(entry=>entry.span)),
  ...(kase.timeline||[]).filter(entry=>entry.ts!=null&&names([entry.ip,entry.title,entry.detail,entry.note].filter(Boolean).join("\n"),value)).map(({ts})=>({events:0,first:ts,last:ts}))]);
 const seen=new Map(items.map(item=>[item,seenAt(item)])),cards=new Map();let hidden=0;
 for(const tool of tools)for(const log of tool.logs)for(const item of items){
  const {kind,value,uses}=item,here=seen.get(item);
  // A malicious file is worth following on computers whatever the incident type.
  if(!(log.finds||[]).includes(kind)||!isSuggested(log,category)&&kind!=="hash")continue;
  if(kind==="ip"&&isPrivate(value)&&!["network","hosts"].includes(log.who))continue;
  if(isAsked((guide.requests||[]).filter(request=>request.tool===tool.id&&request.log===log.id),item,here))continue;
  const gap=missing({tool,log,item,groups,coverage,here});if(!gap)continue;
  const key=[tool.id,log.id,`${kind}:${value}`,...(gap.edge?[gap.edge]:[])].join("|");
  if(notNeeded.has(key)){hidden++;continue}
  const id=[tool.id,log.id,kind,gap.edge||(gap.state==="none-of-kind"?gap.state:"")].join("|");
  if(!cards.has(id))cards.set(id,{id,tool,log,kind,state:gap.state,score:0,entries:[]});
  const card=cards.get(id),{events,...times}=here;
  const lead=uses?`used ${uses.map(use=>`${use.ip}${between(use.span)}`).join(" and ")}, and isn't listed in the case yet`:gap.edge?"":events||times.first!=null?`seen${between(times)||" in the logs"}`:"";
  card.score=Math.max(card.score,gap.score+(uses?3:0));
  card.entries.push({kind,value,key,isNew:!!uses,text:[lead,gap.text].filter(Boolean).join("; ")||"in the case",here,from:gap.from,to:gap.to})
 }
 const finished=[...cards.values()].map(card=>{
  const {log,kind,entries}=card,usual=suggestedDates(kase.fields||{},log.days,today),timed=entries.filter(({here})=>here.first!=null);
  const starts=card.state==="dates"?entries.map(entry=>entry.from):[usual.from,...timed.map(({here})=>addDays(dayOf(here.first),-MARGIN))];
  const ends=card.state==="dates"?entries.map(entry=>entry.to):[usual.to,...timed.map(({here})=>addDays(dayOf(here.last),MARGIN))];
  const from=starts.filter(Boolean).sort()[0]||"",last=ends.filter(Boolean).sort().at(-1)||"";
  entries.sort((a,b)=>b.isNew-a.isNew);
  return{...card,stateText:STATES[card.state],from,to:last>today&&from<=today?today:last,targets:entries.map(entry=>entry.value).join(", ")+TARGET(kind,log)}
 }).sort((a,b)=>b.score-a.score);
 const unmatched=[...new Set(coverage.groups.filter(group=>!guideTools().first.concat(guideTools().more).some(tool=>tool.logs.some(log=>holds(log,group)))).map(group=>group.file))];
 return{cards:finished,hidden,tools,indicators:known,shared:coverage.shared.filter(({ip})=>!focus||focus.value===ip),unmatched}
}

const exported={caseIndicators,suggestLogs};
if(inNode)module.exports=exported;else Object.assign(root,exported);
})(globalThis);
