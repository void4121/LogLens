"use strict";
/* Finds entries of a case that may have been recorded twice, and combines two of them.
   Nothing here removes anything by itself: two alike events can both be real, such as repeated sign-ins. */
(root=>{
/* Lowercase, single spaces, and "evil[.]com" or "hxxps://" written the normal way. */
const plain=value=>refang(value).toLowerCase().replace(/\s+/g," ").trim();
const refang=value=>String(value??"").replace(/\bhxxp(s?)(?=\W)/gi,"http$1").replace(/\s?[[({]\s?(?:\.|dot)\s?[\])}]\s?/gi,".").replace(/\s?[[({]\s?(?:@|at)\s?[\])}]\s?/gi,"@").replace(/\[(:|:\/\/)\]/g,"$1");
/* A short name for a text in the list of pairs to keep, so that the case doesn't repeat what was written. */
function fingerprint(text){
 let a=0xdeadbeef,b=0x41c6ce57;
 for(const character of text){const code=character.codePointAt(0);a=Math.imul(a^code,2654435761);b=Math.imul(b^code,1597334677)}
 a=Math.imul(a^(a>>>16),2246822507)^Math.imul(b^(b>>>13),3266489909);
 b=Math.imul(b^(b>>>16),2246822507)^Math.imul(a^(a>>>13),3266489909);
 return(4294967296*(2097151&b)+(a>>>0)).toString(36)
}

/* ---------- wording ---------- */
const FILLER=new Set("a an the of to in on at by for from and or with was were is are be been has have had it its this that they their he she his her user's as via".split(" "));
const NEGATIVE=new Set("no not never without none nobody cannot can't didn't wasn't weren't isn't hasn't unconfirmed".split(" "));
/* An attempt, a plan or a failure is not the same event as the thing itself. */
const NOT_DONE=new Set("failed fail fails failure failing unsuccessful unsuccessfully denied rejected blocked prevented attempt attempts attempted tried pending planned requested scheduled suspected possible possibly unverified".split(" "));
const SAME_WORD=Object.fromEntries([["login",["signin","logon"]],["saw",["detected","observed","noticed","seen","found","identified"]],["opened",["clicked"]],["email",["mail","message","e-mail"]],["account",["mailbox"]]].flatMap(([word,others])=>others.map(other=>[other,word])));
/* The words of a text that carry meaning. */
const words=text=>(plain(text).replace(/\b(sign|log)[ -]?(in|on)\b/g,"$1$2").match(/[\p{L}\p{N}][\p{L}\p{N}@._:/'-]*/gu)||[])
 .map(word=>word.replace(/[._:/'-]+$/,"")).filter(word=>!FILLER.has(word)).map(word=>Object.hasOwn(SAME_WORD,word)?SAME_WORD[word]:word);
/* The same word with a typing mistake or another ending. A digit or an address has to match exactly. */
function nearWord(a,b){
 if(a===b)return true;
 if(a[0]!==b[0]||a.length<4||b.length<4)return false;
 if(!/^[\p{L}'-]{4,}$/u.test(a)||!/^[\p{L}'-]{4,}$/u.test(b)||Math.abs(a.length-b.length)>3)return false;
 let start=0;while(start<a.length&&a[start]===b[start])start++;
 const ending=/^(|e|s|es|d|ed|ing)$/;
 if(start>=4&&ending.test(a.slice(start))&&ending.test(b.slice(start)))return true;
 let end=0;while(end<Math.min(a.length,b.length)-start&&a[a.length-1-end]===b[b.length-1-end])end++;
 const x=a.slice(start,a.length-end),y=b.slice(start,b.length-end);
 return start>0&&(x.length<=1&&y.length<=1||x.length==2&&y===x[1]+x[0])
}
/* Words of a that b doesn't have in exactly the same form. */
function otherWords(a,b){
 const left=new Map();
 for(const word of b)left.set(word,(left.get(word)||0)+1);
 return a.filter(word=>{const count=left.get(word)||0;if(count)left.set(word,count-1);return !count})
}
/* Words of a that b doesn't have. */
function missingWords(a,b){
 const left=otherWords(b,a);
 return otherWords(a,b).filter(word=>{const at=left.findIndex(other=>nearWord(word,other));if(at<0)return true;left.splice(at,1);return false})
}
/* Alike when one says all that the other does and little more. "Alex opened it" and "Sam opened it" each say something the other doesn't. */
function alike(a,b){
 if(!a.length||!b.length)return false;
 // Two quick answers first, because long texts take a while to compare word by word.
 const shared=Math.min(a.length,b.length);
 if(a.length!==b.length&&(shared<3||2*shared/(a.length+b.length)<.75))return false;
 const restA=otherWords(a,b),restB=otherWords(b,a),unlike=(some,others)=>some.some(word=>!others.some(other=>nearWord(word,other)));
 if(unlike(restA,restB)&&unlike(restB,restA))return false;
 const onlyA=missingWords(a,b),onlyB=missingWords(b,a);
 if(onlyA.length&&onlyB.length)return false;
 const extra=[...onlyA,...onlyB];
 if(!extra.length)return true;
 return shared>=3&&2*shared/(a.length+b.length)>=.75&&!extra.some(word=>NEGATIVE.has(word)||NOT_DONE.has(word))
}
const emailsIn=text=>new Set(plain(text).match(/[^\s@<>()"',;:]+@[^\s@<>()"',;:]+\.[a-z]{2,}/g)||[]);
const addressesIn=text=>new Set(plain(text).match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)||[]);
/* Both name someone or something of this kind, and nothing in common. */
const disagree=(a,b)=>a.size>0&&b.size>0&&![...a].some(value=>b.has(value));
/* "maria.lopez" or "Maria Lopez", and "maria.lopez@example.org". */
const accountName=value=>value.split("@")[0].replace(/[\s._-]+/g," ").trim();
const sameAccount=(a,b)=>a.includes("@")!==b.includes("@")&&accountName(a).length>2&&accountName(a)===accountName(b);

/* ---------- pairs ---------- */
const pairKey=(a,b)=>[a,b].sort().join("|");
/* Lists what may be a duplicate of what. Each entry is reported once, against the first one it resembles.
   Pairs to keep are remembered. When A was kept apart from B and from C, B and C are not asked about either. */
function pairUp(entries,compare,kept){
 const settled=new Set(kept||[]),group=new Map(),find=id=>{while(group.has(id))id=group.get(id);return id};
 for(const pair of settled){const[a,b]=pair.split("|").map(find);if(a!==b)group.set(a,b)}
 const pairs=[],paired=new Set(),roots=entries.map(({id})=>find(id));
 entries.forEach((second,at)=>{
  for(let i=0;i<at;i++){
   const first=entries[i];if(paired.has(first.index))continue;
   if(first.id===second.id?settled.has(pairKey(first.id,second.id)):roots[i]===roots[at])continue;
   const why=compare(first,second);if(!why)continue;
   pairs.push({a:first.index,b:second.index,why,key:pairKey(first.id,second.id)});paired.add(second.index);break
  }
 });
 return pairs
}

/* ---------- timeline ---------- */
const NEAR_MINUTES=5;
function timelineDuplicates(timeline,kept){
 const entries=(timeline||[]).map((entry,index)=>{
  const title=String(entry.title||"").replace(/^Note: /,""),all=[title,entry.detail].join(" ");
  return{index,entry,id:"tl:"+(entry.id||fingerprint(all)),log:entry.ev!=null,title:words(title),text:[plain(title),plain(entry.detail),plain(entry.ip)].join("\n"),
   heading:plain(title),emails:emailsIn(all),addresses:addressesIn(`${entry.ip||""} ${all}`)}
 }).filter(({heading})=>heading);
 const compare=(a,b)=>{
  const x=a.entry,y=b.entry;
  if(a.log&&b.log){
   if(x.ev===y.ev&&(x.repo||"default")===(y.repo||"default"))return"event";
   return x.ts!=null&&x.ts===y.ts&&a.text===b.text?"same":""
  }
  if(x.ts==null||y.ts==null)return a.text===b.text?"same":"";
  if(Math.abs(x.ts-y.ts)>NEAR_MINUTES*60000||disagree(a.addresses,b.addresses)||disagree(a.emails,b.emails))return"";
  if(x.ts===y.ts&&a.text===b.text)return"same";
  return a.heading===b.heading||alike(a.title,b.title)?"near":""
 };
 return pairUp(entries,compare,kept)
}
/* Adds text unless it is there already. */
function joinText(text,more){
 if(!plain(more)||plain(text).includes(plain(more)))return text||"";
 return !plain(text)||plain(more).includes(plain(text))?more:`${text}\n${more}`
}
/* The entry that stays: the one linked to a log event, or else the one that says more. */
function timelineKeeper(a,b){
 if((a.ev!=null)!==(b.ev!=null))return a.ev!=null?a:b;
 const size=entry=>[entry.title,entry.detail,entry.note,entry.ip].join("").length+(entry.ts!=null?1000:0);
 return size(b)>size(a)?b:a
}
function mergeTimeline(a,b){
 const keep=timelineKeeper(a,b),other=keep===a?b:a,merged={...keep};
 merged.ts=keep.ts??other.ts;merged.ip=keep.ip||other.ip||"";
 merged.detail=joinText(keep.detail,other.detail);merged.note=joinText(keep.note,other.note);
 const origin=keep.origin||other.origin;if(origin)merged.origin=origin;
 if(missingWords(words(other.title),words(`${merged.title} ${merged.detail}`)).length)merged.detail=joinText(other.title,merged.detail);
 return merged
}

/* ---------- indicators ---------- */
function indicator(ioc){
 const value=plain(ioc.value),link=ioc.kind==="url"||/^https?:\/\//.test(value);
 return link?"link:"+value.replace(/^https?:\/\//,"").replace(/\/+$/,""):value.replace(/\.$/,"")
}
function iocDuplicates(iocs,kept){
 const entries=(iocs||[]).map((ioc,index)=>({index,ioc,value:plain(ioc.value),key:indicator(ioc),id:"ioc:"+fingerprint(`${ioc.kind}|${String(ioc.value).trim().toLowerCase()}`)})).filter(({value})=>value);
 const compare=(a,b)=>{
  if(a.key===b.key)return a.ioc.kind!==b.ioc.kind?"kinds":a.value===b.value?"same":"link";
  return a.ioc.kind==="user"&&b.ioc.kind==="user"&&sameAccount(a.value,b.value)?"account":""
 };
 return pairUp(entries,compare,kept)
}
/* The indicator that stays: one that can be looked up as it is written, has a type, and is a full address. */
function iocKeeper(a,b){
 const rank=ioc=>(String(ioc.value).trim()===refang(ioc.value).trim()?4:0)+(ioc.kind!=="other"?2:0)+(ioc.kind==="user"&&ioc.value.includes("@")?1:0);
 return rank(b)>rank(a)?b:a
}
/* mergeLookups comes from merge.js. */
function mergeIoc(a,b,mergeLookups){
 const keep=iocKeeper(a,b),other=keep===a?b:a,merged={...keep,note:joinText(keep.note,other.note),source_entities:[...new Set([...(keep.source_entities||[]),...(other.source_entities||[])])]};
 const lookups=mergeLookups(keep.lookups||[],other.lookups||[]);if(lookups.length)merged.lookups=lookups;
 const origin=keep.origin||other.origin;if(origin)merged.origin=origin;
 return merged
}

/* ---------- lines of a text box, or a list of bullets ---------- */
const LINE_BREAK=/\r?\n/,LIST_BREAK=/\r?\n|[,;]/;
function lineDuplicates(field,lines,kept){
 const entries=(lines||[]).map((line,index)=>{
  const value=plain(line).replace(/^[-*•]+\s*/,"").replace(/[.;,]+$/,"");
  return{index,value,words:words(value),emails:emailsIn(value),addresses:addressesIn(value),id:`${field}:${fingerprint(String(line).trim())}`}
 }).filter(({value})=>value);
 const people=/^(comp_user|phish_sender)$/.test(field);
 const compare=(a,b)=>{
  if(a.value===b.value)return"same";
  if(people){
   if(sameAccount(a.value,b.value))return"account";
   if(a.emails.size===1&&b.emails.size===1)return disagree(a.emails,b.emails)?"":"account"
  }
  return !disagree(a.emails,b.emails)&&!disagree(a.addresses,b.addresses)&&alike(a.words,b.words)?"near":""
 };
 return pairUp(entries,compare,kept)
}
/* Which of two lines says more. Returns "a" or "b". */
const fullerLine=(a,b)=>refang(b).trim().length>refang(a).trim().length||refang(b).length===refang(a).length&&a!==refang(a)&&b===refang(b)?"b":"a";
/* Takes one item out of a text and leaves the rest as it was typed. */
function removeLine(text,index,separator){
 const parts=text.split(new RegExp(`(${separator.source})`));
 parts.splice(index?index*2-1:0,2);
 return index?parts.join(""):parts.join("").replace(/^ +/,"")
}

const exported={plain,refang,timelineDuplicates,timelineKeeper,mergeTimeline,iocDuplicates,iocKeeper,mergeIoc,lineDuplicates,fullerLine,removeLine,LINE_BREAK,LIST_BREAK};
if(typeof module!=="undefined"&&module.exports)module.exports=exported;else Object.assign(root,exported);
})(globalThis);
