/* What to pull from each tool, for whom and for which dates. The Log guide, opened from the Logs tab, draws it.
   Steps come from the page in each tool's `docs`, checked in December 2026. `unconfirmed` says what the vendor's public pages do not show. */
(root=>{
/* Ids of tools to list first. The rest then go under "More tools". Empty lists every tool from A to Z. */
const FIRST_TOOLS=[];
/* Incident types that need every log: nobody knows yet what happened. Playbooks made by the user count as these too. */
const BROAD=["soc","other"];
const KNOWN=["phishing","account","edr","firewall","soc","malware","data","bec","insider","vuln","other"];
/* Who a log is pulled for. */
const WHO={
 users:"The affected accounts. Also search any suspicious IP address across every account.",
 recipients:"Everyone who received the message, not only the person who reported it.",
 hosts:"The affected computers and servers, and any others that show the same activity.",
 network:"The IP addresses and computers in the alert, in both directions.",
 everyone:"The whole organization, because the change could come from any administrator or account."
};
const GOOGLE="https://knowledge.workspace.google.com/admin/reports/";
/* logs: `days` is how far before the reported date to start, `for` the incident types that usually need it.
   For suggestions: `finds` lists the kinds of indicator this log can be searched for. `read` says how to know the log among
   imported files, and is left out when LogLens can't tell. `sparse` logs can go days without an event, so a late first
   event doesn't mean that days are missing. `oneExport` tools put several of their logs in the same file. */
const TOOLS=[
 {id:"aws-cloudtrail",name:"AWS CloudTrail",group:"Cloud",docs:"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events-console.html",
  oneExport:true,keeps:"Event history keeps 90 days, one Region at a time. Older events need a trail or an event data store.",
  steps:["Open CloudTrail → Event history and pick the Region. Repeat for each Region in use.","Set the time range and one filter. Clear the default filter “Read only = false” if you also need read events.","Choose Download events → Download as JSON (or CSV)."],
  logs:[
   {id:"identity",title:"Activity of the affected users and keys",why:"Shows what a stolen account or access key did.",where:"Event history",filter:"User name, or AWS access key",who:"users",days:30,for:["account","data","insider","malware"],finds:["user"],read:{type:"cloudtrail"}},
   {id:"console",title:"Console sign-ins",why:"Shows sign-ins from unfamiliar IP addresses.",where:"Event history",filter:"Event name: ConsoleLogin",who:"everyone",days:30,for:["account","insider"],finds:["user","ip"],read:{type:"cloudtrail",event:/^ConsoleLogin/i}},
   {id:"changes",title:"Changes to users, keys and permissions",why:"Finds access the attacker left behind.",where:"Event history",filter:"Event source: iam.amazonaws.com",who:"everyone",days:30,for:["account","data","insider","vuln"],finds:["user","ip"],read:{type:"cloudtrail",event:/(User|Role|Policy|AccessKey|LoginProfile|Group|MFADevice)$/i}},
   {id:"data",title:"Storage access (data events)",why:"Shows which S3 objects were read or copied.",where:"The trail's S3 bucket, or the event data store",filter:"Only there if data events were switched on before the incident",who:"users",days:30,for:["data"],finds:["user","ip"],read:{type:"cloudtrail",event:/Object(s|Acl|Tagging)?$/i}}]},
 {id:"check-point-harmony",name:"Check Point Harmony Email",group:"Email",docs:"https://sc1.checkpoint.com/documents/Harmony_Email_and_Collaboration/Topics-Harmony-Email-Collaboration-Admin-Guide/Managing-Security-Events/Mail_Explorer.htm",
  keeps:"Security events: 12 months.",unconfirmed:"The export from the Events page is not described in the pages we could read. Mail Explorer's is.",
  steps:["Open Mail Explorer, set the filters and choose Search.","Choose Actions → Export to CSV. One export holds up to 20,000 emails.","More than 500 emails are sent to you by email. System Settings → System Tasks shows the progress."],
  logs:[
   {id:"messages",title:"The message and everyone who got it",why:"Shows every copy, who received it and whether it was quarantined.",where:"Mail Explorer",filter:"Subject, sender, or a link in the email body",who:"recipients",days:14,for:["phishing","bec","malware","account"],finds:["user","domain","url"]},
   {id:"sent",title:"Mail sent from the affected accounts",why:"Shows whether a stolen account sent more phishing.",where:"Mail Explorer",filter:"Sender: the account. Direction: internal and outgoing",who:"users",days:14,for:["phishing","account","bec"],finds:["user"]},
   {id:"events",title:"Security events",why:"Shows phishing, malware and data loss detections.",where:"Events",filter:"The affected users and dates",who:"users",days:30,for:["phishing","bec","malware","account","data"],finds:["user"],read:{type:"checkpoint-harmony"}},
   {id:"anomalies",title:"Unusual sign-ins and mailbox rules",why:"Check Point flags sign-ins from malicious IP addresses and rules that hide or delete mail.",where:"Events",filter:"Anomaly events",who:"users",days:30,for:["phishing","account","bec"],finds:["user","ip"]}]},
 {id:"cisco-duo",name:"Cisco Duo",group:"Sign-in",docs:"https://duo.com/docs/administration-reporting",
  keeps:"Kept until deleted, unless an administrator set a limit. A report covers up to 180 days.",
  steps:["In the Duo Admin Panel, open Reports and pick the log.","Widen the time range, which starts at the last 24 hours, and filter by user.","Choose Export → JSON or CSV."],
  logs:[
   {id:"authentication",title:"Authentication Log",why:"Shows approved, denied and reported prompts, with the device and IP address. Many prompts in a row suggest MFA fatigue.",where:"Reports → Authentication Log",filter:"The affected users",who:"users",days:30,for:["phishing","account","bec","insider"],finds:["user","ip"],read:{type:"duo",event:/^authentication/i}},
   {id:"admin",title:"Administrator Actions",why:"Shows new phones, bypass codes and policy changes.",where:"Reports → Administrator Actions",filter:"All administrators",who:"everyone",days:30,for:["account","insider"],finds:[]}]},
 {id:"cisco-firewall",name:"Cisco Secure Firewall Management Center",group:"Firewall",docs:"https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-management-center/221068-monitor-events-using-unified-event-viewe.html",
  keeps:"Depends on the size of the event database. Pull busy networks first.",
  steps:["Open Analysis → Unified Events.","Set the time range, filter, and add the columns you need.","Choose the download icon to save a CSV. It holds only the events that are showing, so narrow the filter and repeat if needed."],
  logs:[
   {id:"connections",title:"Connection events",why:"Shows which computers talked to the suspicious address, and how much was sent.",where:"Analysis → Unified Events",filter:"Event type: Connection. Source or destination IP",who:"network",days:14,for:["firewall","malware","edr","data","vuln"],finds:["ip"]},
   {id:"intrusion",title:"Intrusion events",why:"Shows which rule fired and whether the traffic was dropped.",where:"Analysis → Unified Events",filter:"Event type: Intrusion",who:"network",days:14,for:["firewall","malware","vuln"],finds:["ip"]},
   {id:"files",title:"File and malware events",why:"Shows downloads that crossed the firewall, with their hashes.",where:"Analysis → Unified Events",filter:"Event type: File, Malware",who:"network",days:14,for:["malware","edr","firewall"],finds:["hash"]}]},
 {id:"crowdstrike",name:"CrowdStrike Falcon",group:"Endpoint",docs:"https://library.humio.com/logscale-gdo/searching-data-data-export.html",
  oneExport:true,keeps:"Depends on the subscription. Raw events often expire first, so pull those first.",unconfirmed:"Falcon's console guide needs a customer sign-in, so menu names may differ. The export steps are from CrowdStrike's public search guide.",
  steps:["Open Advanced Event Search, set the time range and run the search.","Choose Save → Export data to file.","Pick JSON, which keeps every field. For CSV, choose Select all under Fields to export, and keep @timestamp."],
  logs:[
   {id:"detections",title:"The detection and its details",why:"Shows the file, process tree, user and what Falcon did about it.",where:"The detections page",filter:"The host or the detection ID",who:"hosts",days:14,for:["edr","malware"],finds:["hash"],read:{type:"crowdstrike",event:/detect/i}},
   {id:"processes",title:"Process activity",why:"Shows what ran before and after the detection.",where:"Advanced Event Search",filter:"#event_simpleName=ProcessRollup2 and the host name",who:"hosts",days:7,for:["edr","malware","vuln"],finds:["hash"],read:{type:"crowdstrike",event:/^(Synthetic)?ProcessRollup/i}},
   {id:"network",title:"DNS and network connections",why:"Shows contact with malicious addresses, and other hosts that did the same.",where:"Advanced Event Search",filter:"#event_simpleName=DnsRequest or NetworkConnectIP4",who:"hosts",days:14,for:["edr","malware","firewall","data"],finds:["ip","domain"],read:{type:"crowdstrike",event:/^(DnsRequest|NetworkConnect|NetworkReceive)/i}},
   {id:"logons",title:"Sign-ins on the host",why:"Shows who used the host and whether the attacker moved to others.",where:"Advanced Event Search",filter:"#event_simpleName=UserLogon",who:"hosts",days:14,for:["edr","malware","insider"],finds:["user"],read:{type:"crowdstrike",event:/^UserLogon/i}}]},
 {id:"fortinet",name:"Fortinet FortiGate",group:"Firewall",docs:"https://community.fortinet.com/fortigate-3/technical-tip-how-to-download-logs-from-fortigate-gui-97198",
  keeps:"Depends on the disk, FortiAnalyzer or FortiCloud plan. Logs kept only in memory are lost on restart.",
  steps:["Open Log & Report, pick the log and choose where it is stored, such as Disk or FortiAnalyzer.","Set the time range and filters, then choose the download icon at the top left.","On FortiOS 7.4 to 7.6.3, the gear icon → Export can also save CSV or JSON."],
  logs:[
   {id:"traffic",title:"Forward Traffic",why:"Shows which computers talked to the suspicious address, and how much was sent.",where:"Log & Report → Forward Traffic",filter:"Source or destination IP",who:"network",days:14,for:["firewall","malware","edr","data","vuln"],finds:["ip"]},
   {id:"security",title:"Security Events",why:"Shows intrusion, antivirus and web filter hits, and whether they were blocked.",where:"Log & Report → Security Events",filter:"The IP address or signature",who:"network",days:14,for:["firewall","malware","vuln"],finds:["ip","domain","url"]},
   {id:"system",title:"System and VPN events",why:"Shows VPN sign-ins and changes to the firewall itself.",where:"Log & Report → System Events",filter:"VPN events and administrator sign-ins",who:"users",days:30,for:["account","firewall","insider","vuln"],finds:["user","ip"]}]},
 {id:"google-admin",name:"Google Admin console",group:"Cloud",docs:GOOGLE+"data-retention-and-lag-times",
  keeps:"About 6 months for most logs. Some events appear hours late, so pull again if something is missing. Google's page lists each log.",
  steps:["Open Reporting → Audit and investigation and pick the log.","Add filters for the user and dates. A search starts at the last 7 days.","Choose Export all. One export holds up to 100,000 rows.","Open the file under Export action results, then choose File → Download → CSV in Google Sheets."],
  logs:[
   {id:"gmail",title:"Gmail log events",why:"Shows who clicked the link, opened the message or downloaded the attachment.",where:"Gmail log events",filter:"Event: Link click, View, Attachment download, Send. Then the subject, message ID or link domain",who:"recipients",days:14,docs:GOOGLE+"gmail-log-events",for:["phishing","account","bec","malware","data"],finds:["user","domain","url"],read:{type:"gmail"}},
   {id:"user",title:"User log events",why:"Shows sign-ins, and changes to passwords and 2-Step Verification. Look up unfamiliar IP addresses on the IOCs tab.",where:"User log events",filter:"The affected users. Then each suspicious IP address, for all users",who:"users",days:30,docs:GOOGLE+"user-log-events",for:["phishing","account","bec","data","insider"],finds:["user","ip"],read:{type:"login"}},
   {id:"context-aware",title:"Context-Aware Access log events",why:"Shows which IP addresses and devices reached which apps, and what was denied.",where:"Context Aware Access log events",filter:"The affected users",who:"users",days:30,docs:GOOGLE+"context-aware-access-log-events",for:["phishing","account","bec","insider"],finds:["user","ip"]},
   {id:"drive",title:"Drive log events",why:"Shows uploads, downloads and files shared outside the organization.",where:"Drive log events",filter:"Event: Download, Upload. Then a second search with Visibility: Shared externally",who:"users",days:30,docs:GOOGLE+"drive-log-events",for:["phishing","account","data","insider","bec"],finds:["user","ip"],read:{type:"drive"}},
   {id:"oauth",title:"OAuth log events",why:"Shows connected apps and add-ons, which can keep access after a password reset.",where:"OAuth log events",filter:"Event: Grant",who:"users",days:30,docs:GOOGLE+"oauth-log-events",for:["phishing","account","bec","data"],finds:["user","ip"],read:{type:"token"},sparse:true},
   {id:"admin",title:"Admin log events",why:"Shows new administrators, changed settings and reset passwords.",where:"Admin log events",filter:"All administrators",who:"everyone",days:30,docs:GOOGLE+"admin-log-events",for:["account","insider","data"],finds:[],read:{type:"admin"}},
   {id:"takeout",title:"Takeout log events",why:"Shows whether someone exported a whole account.",where:"Takeout log events",filter:"The affected users",who:"users",days:30,docs:GOOGLE+"takeout-log-events",for:["account","data","insider"],finds:["user"]}]},
 {id:"microsoft-defender",name:"Microsoft Defender",group:"Endpoint",docs:"https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-results",
  keeps:"Advanced hunting: 30 days, or 90 with some licenses. Device timeline: 90 days.",
  steps:["In the Defender portal, open Hunting → Advanced hunting and run a query on the table below.","Choose Export. The file is an Excel workbook with up to 100,000 rows.","Import the workbook as it is."],
  logs:[
   {id:"incidents",title:"Incidents",why:"Shows the alerts, users and devices that Defender linked together.",where:"Incidents & alerts → Incidents → Export (CSV, up to 10,000)",filter:"The time range. It starts at the last week",who:"everyone",days:30,docs:"https://learn.microsoft.com/en-us/defender-xdr/incident-queue",for:["edr","malware","phishing","account"],finds:[]},
   {id:"email",title:"Email and link clicks",why:"Shows who received the message and who clicked.",where:"Advanced hunting",filter:"Tables: EmailEvents, EmailUrlInfo, UrlClickEvents",who:"recipients",days:14,for:["phishing","bec","malware","account"],finds:["user","domain","url"],read:{type:"defender",event:/^(Deliver|Block|Junk|Replace|Click|Url)/i}},
   {id:"device",title:"Device activity",why:"Shows processes, files, connections and sign-ins on the device.",where:"Advanced hunting",filter:"Tables: DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceLogonEvents",who:"hosts",days:14,for:["edr","malware","vuln","insider"],finds:["user","ip","domain","url","hash"],read:{type:"defender",event:/^(?!Deliver|Block|Junk|Replace|Click|Url)/i}},
   {id:"timeline",title:"Device timeline",why:"Shows everything on one device in order.",where:"Assets → Devices → the device → Timeline",filter:"Up to 7 days in each export",who:"hosts",days:7,docs:"https://learn.microsoft.com/en-us/defender-endpoint/device-timeline-event-flag",for:["edr","malware"],finds:[]}]},
 {id:"microsoft-entra",name:"Microsoft Entra ID",group:"Sign-in",docs:"https://learn.microsoft.com/entra/identity/monitoring-health/howto-download-logs",
  keeps:"30 days with a P1 or P2 license, and only 7 days with the free one. Pull these first.",
  steps:["In the Entra admin center, open Entra ID → Monitoring & health and pick the log.","Set the dates and filters, then choose Download.","Pick JSON or CSV. Sign-in logs hold up to 100,000 rows a file, audit logs up to 250,000."],
  logs:[
   {id:"interactive",title:"Interactive sign-ins",why:"Shows where the account signed in from, the app, and whether MFA was passed. Look up unfamiliar IP addresses on the IOCs tab.",where:"Sign-in logs",filter:"The affected users. Then each suspicious IP address, for all users",who:"users",days:30,for:["phishing","account","bec","insider","data"],finds:["user","ip"],read:{type:"entra-id",event:/^Sign-in/i,file:/^(?!.*non-?interactive)/i}},
   {id:"non-interactive",title:"Non-interactive sign-ins",why:"Shows stolen sessions, which don't ask for a password again. They are a separate file.",where:"Sign-in logs → Download → Non-interactive sign-ins",filter:"The affected users",who:"users",days:30,for:["phishing","account","bec"],finds:["user","ip"],read:{type:"entra-id",event:/^Sign-in/i,file:/non-?interactive/i}},
   {id:"audit",title:"Audit logs",why:"Shows new MFA methods, approved apps, password resets and role changes.",where:"Audit logs",filter:"The affected users, as target and as initiator",who:"users",days:30,for:["phishing","account","bec","insider"],finds:["user"],read:{type:"entra-id",event:/^(?!Sign-in)/i},sparse:true}]},
 {id:"microsoft-purview",name:"Microsoft Purview",group:"Cloud",docs:"https://learn.microsoft.com/en-us/purview/audit-search",
  oneExport:true,keeps:"180 days. With E5 licenses, 1 year for Exchange, SharePoint, OneDrive and Entra ID.",
  steps:["Open purview.microsoft.com → Audit → Search.","Set the dates in UTC, the users, and the activities below. Then choose Search.","Open the finished search and choose Export. The CSV holds up to 50,000 rows, or 1,000,000 with Audit (Premium)."],
  logs:[
   {id:"rules",title:"Mailbox rules and forwarding",why:"Attackers use rules to hide replies or forward mail.",where:"Audit → Search",filter:"Operations: New-InboxRule, Set-InboxRule, UpdateInboxRules, Set-Mailbox",who:"users",days:30,docs:"https://learn.microsoft.com/purview/audit-log-identify-mailbox-rules",for:["phishing","account","bec"],finds:["user"],read:{type:"purview",event:/InboxRule|^Set-Mailbox$/i}},
   {id:"mail",title:"Mail read and sent",why:"Shows which messages an attacker opened or sent.",where:"Audit → Search",filter:"Operations: MailItemsAccessed, Send",who:"users",days:30,docs:"https://learn.microsoft.com/en-us/purview/audit-log-activities",for:["phishing","account","bec","data"],finds:["user"],read:{type:"purview",event:/^(MailItemsAccessed|Send)/i}},
   {id:"files",title:"SharePoint and OneDrive files",why:"Shows downloads and files shared outside the organization.",where:"Audit → Search",filter:"Activities: file and page activities, sharing and access request activities",who:"users",days:30,docs:"https://learn.microsoft.com/en-us/purview/audit-log-activities",for:["phishing","account","data","insider"],finds:["user"],read:{type:"purview",event:/^(File|Folder|Page|Sharing|SecureLink|AnonymousLink|CompanyLink|AddedToSecureLink)/i}},
   {id:"permissions",title:"Mailbox permissions",why:"Shows whether someone was given access to another mailbox.",where:"Audit → Search",filter:"Operations: Add-MailboxPermission",who:"users",days:30,docs:"https://learn.microsoft.com/en-us/purview/audit-log-activities",for:["account","bec","insider"],finds:["user"],read:{type:"purview",event:/^Add-MailboxPermission/i}}]},
 {id:"okta",name:"Okta",group:"Sign-in",docs:"https://support.okta.com/help/s/article/Exporting-Okta-Log-Data",
  keeps:"90 days.",
  steps:["In the Okta Admin Console, open Reports → System Log.","Set the dates and enter the search below.","Choose Download CSV. One file holds up to 200,000 rows, so split longer ranges."],
  logs:[
   {id:"signins",title:"Sign-ins and MFA",why:"Shows where the account signed in from and which prompts were approved.",where:"Reports → System Log",filter:"The affected users. Event types that start with user.session or user.authentication",who:"users",days:30,for:["phishing","account","bec","insider"],finds:["user","ip"]},
   {id:"factors",title:"Password and MFA changes",why:"Shows a reset password or a device that the attacker added.",where:"Reports → System Log",filter:"Event types that start with user.account or user.mfa",who:"users",days:30,for:["phishing","account","bec"],finds:["user"]},
   {id:"admin",title:"Administrator and app changes",why:"Shows new administrators, policy changes and app access.",where:"Reports → System Log",filter:"Event types that start with user.account.privilege, policy or application",who:"everyone",days:30,for:["account","insider"],finds:[]}]},
 {id:"palo-alto",name:"Palo Alto Networks",group:"Firewall",docs:"https://docs.paloaltonetworks.com/pan-os/11-0/pan-os-admin/monitoring/view-and-manage-logs/export-logs",
  keeps:"Depends on the disk space given to each log, or on the Panorama or cloud logging plan.",
  steps:["First check Device → Setup → Management → Logging and Reporting Settings → Max Rows in CSV Export. It starts at 2,000 and can go up to 1,048,576.","Open Monitor → Logs, pick the log and set the filter.","Choose Export to CSV, wait for it to finish, then choose Download file."],
  logs:[
   {id:"traffic",title:"Traffic log",why:"Shows which computers talked to the suspicious address, and how much was sent.",where:"Monitor → Logs → Traffic",filter:"Source or destination address",who:"network",days:14,for:["firewall","malware","edr","data","vuln"],finds:["ip"]},
   {id:"threat",title:"Threat log",why:"Shows the threat name, severity and whether it was blocked.",where:"Monitor → Logs → Threat",filter:"The IP address or threat name",who:"network",days:14,for:["firewall","malware","vuln"],finds:["ip","hash"]},
   {id:"url",title:"URL Filtering log",why:"Shows who visited the phishing or malware site.",where:"Monitor → Logs → URL Filtering",filter:"The domain",who:"network",days:14,for:["phishing","malware","firewall","data"],finds:["domain","url"]},
   {id:"vpn",title:"GlobalProtect log",why:"Shows VPN sign-ins and where they came from.",where:"Monitor → Logs → GlobalProtect",filter:"The affected users",who:"users",days:30,for:["account","insider","vuln"],finds:["user","ip"]}]},
 {id:"proofpoint",name:"Proofpoint",group:"Email",docs:"https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation/SIEM_API",
  keeps:"Essentials email logs: 30 days. Targeted Attack Protection's log download: 7 days, so pull it first.",unconfirmed:"Proofpoint's public pages don't describe a file export on screen, so ask your Proofpoint administrator how they export.",
  steps:["Essentials: open Logs → Log Search and filter by date, sender, recipient or subject. A search shows up to 1,000 emails.","Targeted Attack Protection: an administrator can download clicks and messages as JSON through the SIEM API, one hour at a time."],
  logs:[
   {id:"messages",title:"Message logs",why:"Shows every copy of the message, who received it and whether it was blocked.",where:"Log Search, or the SIEM API (messages delivered and blocked)",filter:"Sender, subject and dates",who:"recipients",days:14,for:["phishing","bec","malware","account"],finds:["user","domain"],read:{type:"proofpoint",event:/^Message/i}},
   {id:"clicks",title:"Link clicks",why:"Shows who clicked, and whether the page was blocked.",where:"The SIEM API (clicks permitted and blocked)",filter:"Permitted clicks matter most",who:"recipients",days:7,for:["phishing","malware","account","bec"],finds:["user","domain","url"],read:{type:"proofpoint",event:/^Click/i}}]},
 {id:"sentinelone",name:"SentinelOne",group:"Endpoint",docs:"https://www.sentinelone.com/resources/datasheets/data-retention-solution-brief/",
  keeps:"Depends on the subscription. Raw events often expire first, so pull those first.",unconfirmed:"SentinelOne's console guide needs a customer sign-in, so menu names may differ.",
  steps:["For raw events, open Event Search, set the time range and filter by the endpoint name.","Choose Export or Download. Pick JSON if it is offered.","Large searches can be cut short, so split long time ranges."],
  logs:[
   {id:"threats",title:"Threats",why:"Shows the file, its hash, the process and what SentinelOne did about it.",where:"The threats or alerts page",filter:"The endpoint or file hash",who:"hosts",days:14,for:["edr","malware"],finds:["hash"]},
   {id:"events",title:"Process, file and network events",why:"Shows what ran before and after the threat, and other endpoints that did the same.",where:"Event Search",filter:"The endpoint name, hash, or destination address",who:"hosts",days:14,for:["edr","malware","firewall","vuln","data"],finds:["user","ip","domain","url","hash"]}]},
 {id:"splunk",name:"Splunk",group:"Log search",docs:"https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.4/export-search-results/export-data-using-splunk-web",
  keeps:"Depends on each index. Ask how long the ones you need are kept.",
  steps:["Run the search with the time range set. Leave out commands that total or group events.","Choose Export, then the format JSON or CSV.","Leave Number of Results blank to export everything."],
  logs:[
   {id:"accounts",title:"Everything about the affected accounts",why:"Finds activity in products you didn't think to ask about.",where:"Search",filter:"The username and the email address, in all indexes",who:"users",days:30,for:["phishing","account","bec","data","insider"],finds:["user"]},
   {id:"indicators",title:"Everything about the suspicious indicators",why:"Finds other accounts and computers that touched the same address, domain or file.",where:"Search",filter:"Each IP address, domain and hash, in all indexes",who:"network",days:30,for:["phishing","account","edr","firewall","malware","data","vuln"],finds:["ip","domain","url","hash"]},
   {id:"hosts",title:"Everything about the affected hosts",why:"Shows Windows, endpoint and firewall events side by side.",where:"Search",filter:"The host name and its IP address",who:"hosts",days:14,for:["edr","malware","firewall","vuln"],finds:[]}]},
 {id:"stellar-cyber",name:"Stellar Cyber",group:"Log search",docs:"https://docs.stellarcyber.ai/6.6.x/Using/Investigate/Threat-Hunting.htm",
  keeps:"Depends on the subscription.",unconfirmed:"Stellar Cyber's documentation needs a customer sign-in, so these steps are a starting point. Check them on screen.",
  steps:["Open the case or alert, or search the raw records under Investigate → Threat Hunting.","Set the time range and filter by user, host or IP address.","Export the table. Pick JSON if it is offered, because it keeps every field."],
  logs:[
   {id:"alerts",title:"The case and its alerts",why:"Shows which detections were linked, and which products they came from.",where:"Cases",filter:"The case or alert ID",who:"network",days:14,for:["edr","firewall","malware","account"],finds:[]},
   {id:"records",title:"Raw records behind the alerts",why:"Shows the original events, which the alert only sums up.",where:"Investigate → Threat Hunting",filter:"The users, hosts and IP addresses in the alert",who:"network",days:14,for:["edr","firewall","malware","account","data","vuln"],finds:["user","ip","domain","url","hash"]}]}
];

const lines=value=>String(value??"").split(/[\r\n;,]+/).map(text=>text.trim()).filter(Boolean);
const uniqueText=list=>{const seen=new Set();return list.filter(text=>{const key=text.toLowerCase();return seen.has(key)?false:seen.add(key)})};

/* A tool the analyst added. Each line they wrote is one log. */
const customTool=({id,name,logs})=>({id,name,custom:true,logs:uniqueText(logs||[]).map(title=>({id:title,title,who:"users",days:30,for:KNOWN,finds:["user"]}))});
const isSuggested=(log,category)=>BROAD.includes(category)||!KNOWN.includes(category)||log.for.includes(category);
/* Whether to say that LogLens suggests a log: until someone requests it. A log of a tool that someone added is theirs. */
const stillSuggested=(tool,log,category)=>!tool.custom&&!log.requests?.length&&isSuggested(log,category);
/* Who asked for a log, and when. Every request was made by a person. Older ones don't say by whom, but the audit trail
   may have it: `entries` are its entries. */
function requestedBy(request,entries=[]){
 const entry=entries.find(({area,action,id})=>area=="log_requests"&&action=="added"&&id==request.id);
 return{who:request.origin?.name||personName(entry),at:request.origin?.at||entry?.at||null}
}
/* An account and a computer, as the audit trail shows them. */
const personName=entry=>[entry?.by,entry?.computer].filter(Boolean).join(" on ");
/* The tools to choose from, as those listed first and the rest. `custom` ones follow the built-in ones. */
function guideTools(custom=[],firstIds=FIRST_TOOLS){
 const first=firstIds.map(id=>TOOLS.find(tool=>tool.id==id)).filter(Boolean);
 const rest=TOOLS.filter(tool=>!first.includes(tool)).sort((a,b)=>a.name.localeCompare(b.name,"en"));
 const added=custom.map(customTool);
 return first.length?{first:[...first,...added],more:rest}:{first:[...rest,...added],more:[]}
}
/* What to show: the chosen tools and any that already have requests, with those this incident type needs first. */
function guideSections({tools=[],custom=[],requests=[]},category){
 const all=guideTools(custom),known=[...all.first,...all.more],wanted=tool=>tools.includes(tool.id)||requests.some(request=>request.tool==tool.id);
 const sections=known.filter(wanted).map(tool=>{
  const own=requests.filter(request=>request.tool==tool.id),withRequests=log=>({...log,requests:own.filter(request=>request.log==log.id)});
  const logs=tool.logs.map(withRequests);
  return{tool,suggested:logs.filter(log=>isSuggested(log,category)),others:logs.filter(log=>!isSuggested(log,category)),
   /* Asked for under a name the guide no longer has. */
   loose:own.filter(request=>!tool.logs.some(log=>log.id==request.log))}
 });
 const lost=requests.filter(request=>!known.some(tool=>tool.id==request.tool));
 return{needed:sections.filter(section=>section.suggested.length||section.loose.length),extra:sections.filter(section=>!section.suggested.length&&!section.loose.length),lost}
}

/* The date someone typed, as "2026-11-05". Null when it isn't a full date. */
function dayOf(text){
 const value=String(text??"").trim(),iso=/^(\d{4})-(\d{2})-(\d{2})/.exec(value);
 if(iso)return Number.isNaN(Date.parse(iso[0]+"T00:00:00Z"))?null:iso[0];
 if(!/\b\d{4}\b/.test(value))return null;
 const date=new Date(value);if(Number.isNaN(date.getTime()))return null;
 return`${date.getFullYear()}-${String(date.getMonth()+1).padStart(2,"0")}-${String(date.getDate()).padStart(2,"0")}`
}
const addDays=(day,count)=>new Date(Date.parse(day+"T00:00:00Z")+count*86400000).toISOString().slice(0,10);
/* Dates to ask for: from `days` before the incident was reported until a week after it, but not into the future. */
function suggestedDates(fields,days,today){
 const reported=dayOf(fields.rep_date)||dayOf(fields.date);
 if(!reported)return{from:"",to:""};
 const later=addDays(reported,7);
 return{from:addDays(reported,-days),to:later<today||today<reported?later:today}
}
/* Whom to ask for, from what the case already holds. Empty when it holds nothing suitable. */
function suggestedTargets(who,fields,iocs=[]){
 if(who=="everyone")return"Everyone";
 if(who=="recipients")return"Everyone who received the message";
 const from=(keys,kind)=>uniqueText([...keys.flatMap(key=>lines(fields[key])),...iocs.filter(ioc=>ioc.kind==kind).map(ioc=>String(ioc.value).trim())]).join(", ");
 return who=="hosts"?from(["host","asset"],""):who=="network"?from(["src","dst","host"],"ip"):from(["comp_user","victim","host_user","subject"],"user")
}
const REQUEST_STATES=[["todo","To request"],["requested","Requested"],["received","Received"]];
const exported={GUIDE_TOOLS:TOOLS,GUIDE_WHO:WHO,REQUEST_STATES,guideTools,guideSections,isSuggested,stillSuggested,requestedBy,personName,addDays,suggestedDates,suggestedTargets,guideLines:text=>uniqueText(String(text??"").split(/\r?\n/).map(line=>line.trim()).filter(Boolean))};
if(typeof module!=="undefined"&&module.exports)module.exports=exported;else Object.assign(root,exported);
})(globalThis);
