/* The made-up cases of the guided tour, ready to send to its own workspace. Only example.org names and documentation
   IP ranges. The story starts three days before the tour does, so that dates look current. */
(root=>{
const PEOPLE=["maria.lopez","jordan.lee","sam.okafor","priya.nair","chris.novak","dana.kim"];
const VICTIM="maria.lopez",SECOND="sam.okafor",ATTACKER="203.0.113.77",OTHER="203.0.113.90",SITE="login-example.net";
const HASH="4d7a0c7e9b1f45a2836e0c5d9f7b2a1864c3e5d70f9a8b6c2d1e4f3a5b7c9d08",OFFICE="192.0.2.10";
const HOUR=36e5,DAY=864e5,mail=name=>`${name}@example.org`,homeIp=name=>`198.51.100.${20+PEOPLE.indexOf(name)}`;
/* The same numbers every time, so that the tour looks the same for everyone. */
function numbers(){let state=20261215;return()=>((state=(state*48271)%2147483647)/2147483647)}
const cell=value=>`"${String(value??"").replaceAll('"','""')}"`;
function csv(rows){const keys=[...new Set(rows.flatMap(Object.keys))];return[keys,...rows.map(row=>keys.map(key=>row[key]))].map(row=>row.map(cell).join(",")).join("\n")}

function tourSample(now){
 const day=Math.floor(now/DAY)*DAY-3*DAY,at=(hour,minute=0,second=0)=>day+hour*HOUR+minute*6e4+second*1e3;
 const date=ts=>new Date(ts).toISOString().slice(0,10),second=ts=>new Date(ts).toISOString().slice(0,19);
 const random=numbers(),pick=list=>list[Math.floor(random()*list.length)],worktime=()=>day+(Math.floor(random()*3)-1)*DAY+(13+(random()+random())*4.5)*HOUR;
 const files=["Budget.xlsx","Vendor list.xlsx","Onboarding.docx","Payroll export.csv"];

 const audit=[],record=(ts,operation,workload,name,ip,more={})=>audit.push({ts,operation,workload,name,ip,more});
 for(let i=0;i<240;i++){const name=pick(PEOPLE),[operation,workload]=pick([["UserLoggedIn","AzureActiveDirectory"],["MailItemsAccessed","Exchange"],["Send","Exchange"],["FileAccessed","SharePoint"],["FileModified","SharePoint"]]);
  record(worktime(),operation,workload,name,random()<.7?OFFICE:homeIp(name),workload=="SharePoint"?{SourceFileName:pick(files)}:{})}
 record(at(14,12,9),"UserLoggedIn","AzureActiveDirectory",VICTIM,ATTACKER,{UserAgent:"python-requests/2.31"});
 record(at(14,15,41),"New-InboxRule","Exchange",VICTIM,ATTACKER,{RuleName:"archive",SubjectContains:"invoice",MoveToFolder:"RSS Feeds"});
 for(let i=0;i<18;i++)record(at(14,20)+i*11e3,"MailItemsAccessed","Exchange",VICTIM,ATTACKER);
 for(let i=0;i<12;i++)record(at(14,31)+i*9e3,"FileDownloaded","SharePoint",VICTIM,ATTACKER,{SourceFileName:pick(files)});
 record(at(15,2,30),"UserLoggedIn","AzureActiveDirectory",SECOND,ATTACKER,{UserAgent:"python-requests/2.31"});
 const purview=csv(audit.sort((a,b)=>a.ts-b.ts).map((event,index)=>({RecordId:index+1,CreationDate:second(event.ts)+"Z",RecordType:event.workload,Operation:event.operation,UserId:mail(event.name),
  AuditData:JSON.stringify({CreationTime:second(event.ts),Operation:event.operation,Workload:event.workload,UserId:mail(event.name),ClientIP:event.ip,ResultStatus:"Succeeded",...event.more})})));

 const vpn=[];
 for(let i=0;i<60;i++){const name=pick(PEOPLE);vpn.push({ts:worktime(),user:mail(name),event:pick(["vpn_connected","vpn_disconnected"]),ip:homeIp(name)})}
 for(let i=0;i<30;i++)vpn.push({ts:at(12,40)+i*21e3,user:mail(pick([VICTIM,SECOND,"dana.kim"])),event:"vpn_login_failed",ip:ATTACKER});
 const gateway=vpn.sort((a,b)=>a.ts-b.ts).map(({ts,...event})=>JSON.stringify({timestamp:new Date(ts).toISOString(),...event,gateway:"vpn1.example.org"})).join("\n");

 /* These times leave out the zone, to show how LogLens marks them. */
 const badges=csv(Array.from({length:24},(_,i)=>({"Time":second(at(12+i%9,i*7%60)).replace("T"," "),"User":mail(PEOPLE[i%PEOPLE.length]),"Event":i%5?"Door opened":"Door refused","Door":i%2?"North entrance":"Server room"})));

 /* `find` says which imported event an entry is pinned from. */
 const timeline=[
  {find:event=>event.event=="vpn_login_failed",title:"Password guessing against the VPN",note:"30 failed sign-ins in ten minutes, all from one address."},
  {find:event=>event.event=="UserLoggedIn"&&event.actor==mail(VICTIM),title:"First sign-in from the attacker's address",note:"Not a known address for this user."},
  {find:event=>event.event=="New-InboxRule",title:"Inbox rule hides messages about invoices",note:"Moves them to RSS Feeds, so the user would not see replies."},
  {find:event=>event.event=="FileDownloaded",title:"12 files downloaded from SharePoint",note:"Includes a payroll export."},
  {ts:at(15,35),title:"Password reset and sessions revoked",detail:"Both affected accounts",source:"manual"},
  {ts:at(15,37),title:"Passwords reset and sessions revoked",detail:"Both affected accounts",source:"manual"}
 ];
 const place=(ip,city,region,country,latitude,longitude)=>[{provider:"Example provider",kind:"ip",indicator:ip,verdict:"Suspicious",summary:"Made-up result for the tour",details:["Country: "+country,"Region: "+region,"City: "+city,"Network owner: Example Hosting","Latitude: "+latitude,"Longitude: "+longitude],reference:"",at:at(16)}];
 const attacker={kind:"ip",value:ATTACKER,note:"Signed in to two accounts and guessed VPN passwords",lookups:place(ATTACKER,"Madrid","Madrid","Spain",40.42,-3.7)};
 return{
  search:ATTACKER,
  logs:[["microsoft-365-audit.csv",purview],["vpn-gateway.jsonl",gateway],["door-badges.csv",badges]],
  timeline,
  /* Opened first, so that the main case is the newest. */
  other:{title:"Fake invoice from a lookalike vendor",category:"bec",severity:"High",owner:"Priya Nair",fields:{status:"Contained"},iocs:[{...attacker,note:"Sent the fake invoice"},{kind:"domain",value:"vendor-example.net",note:"Lookalike of the real vendor"}]},
  main:{title:"Sample: phished account read mail and downloaded files",category:"phishing",severity:"High",owner:"Jordan Lee",done:6,
   fields:{status:"Contained",snow:"INC-1042",district:"Example Organization",date:date(day),rep_date:date(day),rep_name:"Maria Lopez",rep_org:"Example Organization",
    comp_user:mail(VICTIM)+"\n"+mail(SECOND),phish_title:"Updated invoice attached",phish_sender:"billing@"+SITE,outcome:"both accounts are secured",
    findings:"The attacker signed in with a stolen password, hid invoice messages with an inbox rule and downloaded 12 files"},
   response_attributes:{detection:["Reported by Maria Lopez through the help desk."],analysis:["Reviewed Microsoft 365 and VPN logs. Both sign-ins came from the same outside address."],
    attack_vector:["A link in the message led to a fake sign-in page."],containment:["Reset both passwords and revoked every session."],eradication:["Removed the inbox rule."],recovery:[],post:[],operations:[]},
   iocs:[attacker,{kind:"ip",value:OTHER,note:"Hosts the fake sign-in page",lookups:place(OTHER,"Toronto","Ontario","Canada",43.65,-79.38)},{kind:"domain",value:SITE,note:"Fake sign-in page"},
    {kind:"user",value:mail(VICTIM),note:"Password stolen"},{kind:"user",value:mail(SECOND),note:"Signed in from the attacker's address"},{kind:"hash",value:HASH,note:"Attachment of the message"}],
   log_guide:{tools:["microsoft-purview","microsoft-entra"],custom:[],not_needed:[],requests:[{id:"tour-request",tool:"microsoft-entra",log:"interactive",title:"Microsoft Entra ID: Interactive sign-ins",targets:mail(VICTIM),from:date(day-30*DAY),to:date(day+DAY),status:"requested",note:""}]},
   notes_log:[{id:"tour-note",ts:at(15,45),by:"Jordan Lee",text:"Sam does not remember clicking the link. Check whether the password was used elsewhere."}]},
  registry:[{kind:"ip",value:ATTACKER,classification:"malicious",confidence:90,tlp:"amber",tags:["phishing"],note:"Seen in two cases"}],
  knowledge:{folders:[{id:"tour-folder",name:"How we work",order:0,parent_id:""}],pages:[{id:"tour-page",folder_id:"tour-folder",title:"Phishing: first hour",content:"<h2>First hour</h2><ul><li>Keep the original message and its headers.</li><li>Find everyone who received it.</li><li>Reset passwords and revoke sessions.</li></ul>",created_at:at(9),updated_at:at(9)}]}
 }
}
const exported={tourSample};
if(typeof module!=="undefined"&&module.exports)module.exports=exported;else Object.assign(root,exported);
})(globalThis);
