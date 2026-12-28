/* Calculations used by the page, kept apart from it so that they can be tested. */
(root=>{
/* ---------- drafting the response write-up ---------- */
// Intake fields that say how an incident started, how it was noticed or what was done. The rest describe it.
const INTAKE_SECTIONS={how:"detection",alert_id:"detection",alert_sev:"detection",soc_name:"detection",soc_source:"detection",escalated_by:"detection",fw_rule:"detection",fw_type:"detection",
 vector:"attack_vector",technique:"attack_vector",cve:"attack_vector",channel:"attack_vector",impersonated:"attack_vector",
 edr_action:"containment",fw_action:"containment",access:"containment",payment:"containment",bank:"containment"};
// Where a sentence of the findings belongs. The sentence itself is never reworded.
const FINDING_SECTIONS=[
 ["recovery",/\b(restored|recovered|re-?enabled|re-?imaged|back in service)\b/i],
 ["eradication",/\b(removed|deleted|purged|pulled|eradicated|cleaned|uninstalled)\b/i],
 ["containment",/\b(reset|revoked|disabled|blocked|isolated|contained|quarantined|suspended|locked)\b/i],
 ["attack_vector",/\b(clicked|opened|entered (their|his|her|the)?\s*(password|credentials?)|submitted credentials?|phish(ed|ing)|exploited|malicious (link|attachment)|initial access)\b/i]];
const items=value=>String(value??"").split(/\r?\n/).map(line=>line.trim().replace(/^[-*•]+\s*/,"")).filter(Boolean);
const joined=list=>list.length<2?list.join(""):`${list.slice(0,-1).join(", ")} and ${list.at(-1)}`;
const sentence=text=>/[.!?]$/.test(text)?text:text+".";
const named=(list,one,many)=>`${list.length==1?one:many}: ${joined(list)}.`;
/* Drafts bullets from what the analyst already recorded. It states nothing that isn't in the fields. */
function draftResponse({category="phishing",fields={},intake=[]}){
 const draft={},value=key=>String(fields[key]??"").trim(),add=(section,text)=>(draft[section]=draft[section]||[]).push(text);
 const by=value("rep_name"),organization=value("rep_org"),on=value("rep_date"),ticket=value("snow");
 if(by||on)add("detection",sentence(["Reported",by&&`by ${by}`,by&&organization&&`at ${organization}`,on&&`on ${on}`,ticket&&`(ticket ${ticket})`].filter(Boolean).join(" ")));
 if(category=="phishing"){
  const accounts=items(value("comp_user")),subjects=items(value("phish_title")),senders=items(value("phish_sender")),origins=items(value("origin_org"));
  if(accounts.length)add("analysis",named(accounts,"Affected account","Affected accounts"));
  if(subjects.length)add("analysis",named(subjects,"Reported email subject","Reported email subjects"));
  if(senders.length)add("analysis",named(senders,"Reported sender","Reported senders"));
  if(origins.length)add("analysis",named(origins,"Originating organization","Originating organizations"));
 }else for(const {key,label} of intake){
  const entered=items(value(key));if(entered.length)add(INTAKE_SECTIONS[key]||"analysis",`${label.replace(/[?:]+$/,"")}: ${sentence(joined(entered))}`)
 }
 const findings=category=="phishing"?value("findings"):value("summary");
 for(const line of items(findings))for(const part of line.split(/(?<=[.!?])\s+(?=[A-Z])/)){
  const section=FINDING_SECTIONS.find(([,pattern])=>pattern.test(part))?.[0]||"analysis";add(section,sentence(/^[a-z]+(\s|$)/.test(part)?part[0].toUpperCase()+part.slice(1):part))
 }
 if(category!="phishing"&&value("impact"))add("analysis",`Impact: ${sentence(value("impact"))}`);
 if(value("outcome"))add("recovery",`Current outcome: ${sentence(value("outcome"))}`);
 return draft
}

/* ---------- times in a chosen zone ---------- */
const formats=new Map();
/* The clock in a zone at a moment. A missing zone means the zone of this PC. */
function wallClock(time,zone){
 let format=formats.get(zone);
 if(!format){format=new Intl.DateTimeFormat("en-US",{timeZone:zone,year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit",hourCycle:"h23",timeZoneName:"short"});formats.set(zone,format)}
 const part=Object.fromEntries(format.formatToParts(new Date(time)).map(({type,value})=>[type,value]));
 return{year:part.year.padStart(4,"0"),month:part.month,day:part.day,hour:part.hour,minute:part.minute,second:part.second,name:part.timeZoneName}
}
const wallText=clock=>`${clock.year}-${clock.month}-${clock.day}T${clock.hour}:${clock.minute}:${clock.second}`;
/* The moment a clock showed "2026-11-05T09:00:00". An hour that happened twice means the first one. A skipped hour moves forward. */
function momentOf(text,zone){
 const asUtc=Date.parse(text+"Z");if(Number.isNaN(asUtc))return null;
 const offsetAt=time=>Date.parse(wallText(wallClock(time,zone))+"Z")-Math.floor(time/1000)*1000;
 const day=86400000,before=offsetAt(asUtc-day),after=offsetAt(asUtc+day);
 const fits=[asUtc-before,asUtc-after].filter(time=>offsetAt(time)==asUtc-time).sort((a,b)=>a-b);
 return fits.length?fits[0]:asUtc-before
}

/* ---------- zooming in time ---------- */
const SECOND=1000,MINUTE=60*SECOND,HOUR=60*MINUTE,DAY=24*HOUR,YEAR=365*DAY;
// The lengths that a time range is zoomed to, so that each click lands on a length people use.
const ZOOM_LENGTHS=[[SECOND,"second",[1,2,5,10,15,30]],[MINUTE,"minute",[1,2,5,10,15,30]],[HOUR,"hour",[1,2,3,6,12]],[DAY,"day",[1,2,4,7,14,30,60,90,180]],[YEAR,"year",[1,2,5,10,20,50]]]
 .flatMap(([unit,name,counts])=>counts.map(count=>({length:unit*count,text:`${count} ${name}${count==1?"":"s"}`})));
/* A range of one length around a moment, moved where needed to stay between two times. It starts on a whole second, except when it is short. */
function rangeAround(middle,{length,text},first,last){
 const start=Math.max(first,Math.min(last-length,middle-length/2)),from=length<MINUTE?Math.round(start):Math.floor(start/SECOND)*SECOND;
 return{from,to:from+length,text}
}
/* The time around one event: 10 minutes, or more when the nearest event like it is further away, up to a day. */
function rangeNear(time,nearest){
 const length=ZOOM_LENGTHS.find(({length})=>length>=10*MINUTE&&(length>=(nearest??0)*2.2||length>=DAY)).length;
 const{from,to}=rangeAround(time,{length},-Infinity,Infinity);return{from,to}
}
/* The next narrower range within what the chart shows, or null when there is none. "bars" are the starts of the bars, which all hold events.
   It keeps the middle of the chart, unless nothing happened there. Then it goes to the nearest bar. */
function zoomIn({from,to,bars,barLength}){
 if(!bars.length)return null;
 const first=Math.max(bars[0],from??-Infinity),last=Math.min(bars.at(-1)+barLength,to??Infinity);
 const next=ZOOM_LENGTHS.findLast(({length})=>length<=(last-first)*.8);
 // A single bar can't be narrowed, but the time around it can.
 if(!next)return bars.length==1&&from!=null&&to!=null&&bars[0]>=from&&bars[0]<=to&&to-from>2*barLength?zoomAround(bars[0]+barLength/2,from,to):null;
 const middle=(first+last)/2,range=rangeAround(middle,next,first,last);
 if(bars.some(bar=>bar>=range.from&&bar+barLength<=range.to))return range;
 const centers=bars.map(bar=>bar+barLength/2).filter(center=>center>=first&&center<=last);
 const nearest=centers.reduce((best,center)=>Math.abs(center-middle)<Math.abs(best-middle)?center:best,centers[0]??middle);
 return rangeAround(nearest,next,first,last)
}
function zoomAround(middle,from,to){
 const next=ZOOM_LENGTHS.findLast(({length})=>length<=(to-from)*.8);return next?rangeAround(middle,next,from,to):null
}
/* The next wider range, or null when all time is shown already. "first" and "last" are the first and last times in the log set.
   Once a range would cover the whole log set it becomes all time, which has no start or end. */
function zoomOut({from,to,first,last}){
 if(from==null&&to==null)return null;
 const all={from:null,to:null,text:"all time"};if(first==null||last==null)return all;
 const start=from??Math.min(first,to),end=to??Math.max(last,from),next=ZOOM_LENGTHS.find(({length})=>length>=Math.abs(end-start)*1.25);
 return!next||next.length>=last-first?all:rangeAround((start+end)/2,next,first,last)
}

/* ---------- IP map ---------- */
// Web Mercator, as used by the map tiles. The map stops short of the poles, where that projection stretches land beyond recognition.
const GEO_TILE_SIZE=256,GEO_MIN_ZOOM=2,GEO_MAX_ZOOM=18,GEO_NORTH=84,GEO_SOUTH=-58,GEO_LIMIT=85.05112878;
const geoWorldSize=zoom=>GEO_TILE_SIZE*Math.pow(2,zoom);
function geoProject(longitude,latitude,zoom){
 const size=geoWorldSize(zoom),lat=Math.max(-GEO_LIMIT,Math.min(GEO_LIMIT,latitude))*Math.PI/180;
 return{x:(longitude+180)/360*size,y:(.5-Math.log((1+Math.sin(lat))/(1-Math.sin(lat)))/(4*Math.PI))*size}
}
function geoUnproject(x,y,zoom){
 const size=geoWorldSize(zoom),longitude=x/size*360-180,mercator=Math.PI*(1-2*y/size),latitude=Math.atan(Math.sinh(mercator))*180/Math.PI;
 return{lon:((longitude+540)%360)-180,lat:Math.max(-GEO_LIMIT,Math.min(GEO_LIMIT,latitude))}
}
const geoBand=zoom=>({top:geoProject(0,GEO_NORTH,zoom).y,bottom:geoProject(0,GEO_SOUTH,zoom).y});
/* The furthest zoom out at which the map still fills the view. */
function geoMinZoom(width,height){
 const band=geoBand(0);
 return Math.min(6,Math.max(GEO_MIN_ZOOM,Math.log2(width/geoWorldSize(0)),Math.log2(height/(band.bottom-band.top))))
}
/* Keeps the view on the map. */
function geoConstrain(center,width,height,zoom){
 const size=geoWorldSize(zoom),{top,bottom}=geoBand(zoom),point=geoProject(center.lon,center.lat,zoom);
 const within=(value,low,high,span)=>high-low<=span?(low+high)/2:Math.max(low+span/2,Math.min(high-span/2,value));
 return geoUnproject(within(point.x,0,size,width),within(point.y,top,bottom,height),zoom)
}

/* One layer of the built-in map ("land", "lakes", "countries", "disputed" or "states") as lists of [longitude, latitude].
   The file stores hundredths of a degree: where each line starts, then steps. */
function mapLines(svg,layer){
 const path=new RegExp(`id="${layer}"[^>]* d="([^"]*)"`).exec(svg)?.[1]||"";
 return path.split("M").slice(1).map(line=>{
  const steps=line.match(/-?\d+/g).map(Number),points=[];let x=0,y=0;
  for(let i=0;i<steps.length;i+=2){x+=steps[i];y+=steps[i+1];points.push([x/100-180,90-y/100])}
  return points
 })
}
/* Who supplied the facts in a row of the location table. */
const providerNames=(results,local)=>[...new Set([...results.map(result=>result.provider),...(local?["GeoLite2 City (local)"]:[])])].filter(Boolean).join(", ");

/* ---------- playbooks ---------- */
/* Moves one item of a list, in place. Returns false when there is nowhere to move it. */
function moveItem(list,from,to){
 if(from===to||from<0||to<0||from>=list.length||to>=list.length)return false;
 list.splice(to,0,...list.splice(from,1));return true
}
/* What the playbook editor works on. Nothing here is shared with the saved playbook, so a cancelled edit leaves no trace. */
function playbookDraft(playbook,suggestions){
 return{label:playbook.label||"",desc:playbook.desc||"",intake:(playbook.intake||[]).map(([key,label])=>[key,label]),
  tasks:(playbook.checklist||[]).map(task=>({text:task.text,kind:task.level?"sub":task.bold?"bold":""})),
  suggestions:Object.fromEntries(Object.entries(suggestions).map(([key,list])=>[key,[...list]]))}
}
/* The playbook to save. Empty rows are dropped, and a new intake field gets a key made from its label. */
function playbookFromDraft(draft,makeKey){
 const used=new Set(draft.intake.map(([key])=>key).filter(Boolean));
 return{label:draft.label.trim()||"Untitled",desc:draft.desc.trim(),
  intake:draft.intake.map(([key,label])=>[key,label.trim()]).filter(([,label])=>label).map(([key,label])=>{
   if(!key){const first=makeKey(label);key=first;for(let n=2;used.has(key);n++)key=first+"_"+n;used.add(key)}
   return[key,label]
  }),
  checklist:draft.tasks.filter(task=>task.text.trim()).map(task=>({text:task.text.trim(),done:false,level:task.kind=="sub"?1:0,bold:task.kind=="bold"})),
  responseAttributes:Object.fromEntries(Object.entries(draft.suggestions).map(([key,list])=>[key,list.filter(text=>text.trim())]))}
}

/* ---------- saved lookups ---------- */
const LOOKUP_FAILED=["Error","Skipped","Rate limited"];
const sameIndicator=(ioc,result)=>result.kind==ioc.kind&&String(result.indicator).trim().toLowerCase()==ioc.value.trim().toLowerCase();
/* What to keep of a finished lookup. Failed and skipped checks are not results, so they are run again next time. */
function lookupsToSave(ioc,results,now){
 return results.filter(result=>sameIndicator(ioc,result)&&!LOOKUP_FAILED.includes(result.verdict)).map(({provider,kind,indicator,verdict,summary,abuse_confidence,details,reference})=>({provider,kind,indicator,verdict,summary,abuse_confidence:abuse_confidence??null,details:details||[],reference:reference||"",at:now}))
}
/* Saved results that belong to the indicator as it is now, not to what it was before a correction. */
const savedLookups=ioc=>(ioc.lookups||[]).filter(result=>sameIndicator(ioc,result));

/* ---------- indicators as text ---------- */
/* The type of an indicator, from the way it is written. */
function guessKind(v){v=v.trim();if(/^(\d{1,3}\.){3}\d{1,3}$/.test(v)||/^[0-9a-f:]+:[0-9a-f:]+$/i.test(v))return"ip";if(/^[a-z]+(\[?:\]?|:)\/\//i.test(v)||/^hxxps?:/i.test(v))return"url";
 if(/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(v))return"user";if(/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i.test(v))return"hash";if(/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(v))return"domain";return"other"}
/* One indicator with its looked-up facts, one per line, ready to paste. Facts nobody supplied are left out. */
function indicatorText({kind,value},results){
 const facts={};
 for(const result of results)for(const detail of result.details||[]){
  const at=detail.indexOf(":");if(at<1)continue;
  const label=detail.slice(0,at).trim(),fact=detail.slice(at+1).trim();if(fact&&facts[label]===undefined)facts[label]=fact
 }
 const lines=[`${kind.toUpperCase()}: ${value}`],add=(label,fact)=>{if(fact)lines.push(`${label}: ${fact}`)};
 add("ASN",facts.ASN);
 add("Country",facts.Country&&facts["Country code"]?`${facts.Country} (${facts["Country code"]})`:facts.Country||facts["Country code"]);
 add("Region",facts.Region||facts.State);add("City",facts.City);
 add("Network owner",facts["Network owner"]||facts["ISP / network owner"]);
 add("Network range",facts["Network range"]);
 add("Associated domain",facts["Associated domain"]);
 add("Domain registrar",facts.Registrar);add("Domain created",facts["Domain created"]);
 const abuse=results.find(result=>result.abuse_confidence!=null);
 if(abuse)lines.push(`Abuse confidence: ${abuse.abuse_confidence}%`);
 add("Tor exit node",facts["Tor exit node"]);
 for(const result of results)if(result.provider!="AbuseIPDB"&&result.summary)lines.push(`${result.provider}: ${String(result.summary).replace(/\s+/g," ").trim().slice(0,180)}`);
 lines.push(`Sources: ${[...new Set(results.map(result=>result.provider))].join(", ")}`);
 return lines.join("\n")
}

/* ---------- linked cases ---------- */
/* Which other cases show in this one. `found` is what the server says about them: `related` share an indicator,
   `linked_by` have a link to this case, and `unlinked_by` were unlinked from it. What this case says wins over what
   the other one says. */
function caseLinks(links,found={}){
 const linked=links.filter(link=>!link.unlinked),unlinked=links.filter(link=>link.unlinked),ids=list=>new Set((list||[]).map(({id})=>id));
 const here=ids(linked),apart=ids(unlinked),elsewhere=(found.unlinked_by||[]).filter(({id})=>!here.has(id)&&!apart.has(id));
 elsewhere.forEach(({id})=>apart.add(id));
 const shown=list=>(list||[]).filter(({id})=>!apart.has(id));
 return{linked,unlinked,elsewhere,related:shown(found.related),linkedBy:shown(found.linked_by)}
}
/* Links or unlinks a case. The note stays, for when it is linked again. */
function setCaseLink(links,id,unlinked,note=""){
 const link=links.find(link=>link.id==id);
 if(link)link.unlinked=unlinked;else links.push({id,note,unlinked})
}
const exported={caseLinks,setCaseLink,guessKind,moveItem,playbookDraft,playbookFromDraft,draftResponse,wallClock,wallText,momentOf,rangeNear,zoomIn,zoomOut,GEO_TILE_SIZE,GEO_MIN_ZOOM,GEO_MAX_ZOOM,geoWorldSize,geoProject,geoUnproject,geoMinZoom,geoConstrain,mapLines,providerNames,LOOKUP_FAILED,sameIndicator,lookupsToSave,savedLookups,indicatorText};
if(typeof module!=="undefined"&&module.exports)module.exports=exported;else Object.assign(root,exported);
})(globalThis);
