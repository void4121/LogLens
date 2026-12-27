"use strict";
/* Three-way merge, used when someone else saved the same case or Knowledge Base first.
   base = what this page last loaded or saved, mine = this page now, theirs = what is on disk.
   Edits to different things combine. Only the same text or setting changed on both sides is a conflict. */
(root=>{
const TIMES=new Set(["updated","updated_at"]);
const isObject=value=>value!==null&&typeof value==="object"&&!Array.isArray(value);
/* Compares content only: key order, save times and empty defaults the server fills in do not count. */
function canonical(value){
 if(Array.isArray(value))return value.length?"["+value.map(item=>canonical(item)||"null").join(",")+"]":"";
 if(isObject(value)){
  const parts=Object.keys(value).sort().filter(key=>!TIMES.has(key)).map(key=>[key,canonical(value[key])]).filter(([,text])=>text);
  return parts.length?"{"+parts.map(([key,text])=>JSON.stringify(key)+":"+text).join(",")+"}":""
 }
 return value===undefined||value===null||value===""||value===false||value===0?"":JSON.stringify(value)
}
const same=(a,b)=>canonical(a)===canonical(b);
const isIoc=item=>isObject(item)&&item.kind!==undefined&&item.value!==undefined;
/* A corrected indicator keeps the id of what it was before, so two corrections of it are matched. */
const iocId=ioc=>`ioc:${ioc.kind}|${String(ioc.value).trim().toLowerCase()}`;
function itemKey(item){
 if(!isObject(item))return "value:"+canonical(item);
 if(isIoc(item)&&!item.id)return iocId(item);
 if(isIoc(item)&&item.id.startsWith("ioc:"))return item.id;
 if(item.id)return "id:"+item.id;
 if(item.a!==undefined&&item.b!==undefined)return `edge:${item.a}|${item.b}`;
 if(item.text!==undefined)return "text:"+item.text;
 if(item.key!==undefined)return "key:"+item.key;
 return "value:"+canonical(item)
}
function keyed(list){
 const seen=new Map(),items=new Map();
 for(const item of list||[]){const key=itemKey(item),count=seen.get(key)||0;seen.set(key,count+1);items.set(`${key}#${count}`,item)}
 return items
}
const itemLabel=item=>isObject(item)?String(item.title||item.text||item.value||item.name||item.label||"").slice(0,60):"";
/* Saved lookup results of one indicator: the newest from each provider. */
function mergeLookups(...lists){
 const newest=new Map();
 for(const result of lists.flat())if(result){
  const key=`${result.provider}|${iocId({kind:result.kind,value:result.indicator})}`,known=newest.get(key);
  if(!known||(result.at||0)>(known.at||0))newest.set(key,result)
 }
 return[...newest.values()]
}
const withoutLookups=item=>{if(!isIoc(item))return item;const{lookups,...rest}=item;return rest};
/* One person can correct an indicator to a value the other person added separately. */
function dropRepeatedIocs(list){
 const seen=new Map();
 return list.filter(item=>{
  if(!isIoc(item))return true;
  const first=seen.get(iocId(item));
  if(!first){seen.set(iocId(item),item);return true}
  if(first.note&&item.note&&first.note!==item.note)return true;
  first.note=first.note||item.note;
  if(item.origin&&!first.origin)first.origin=item.origin;
  first.source_entities=[...new Set([...(first.source_entities||[]),...(item.source_entities||[])])];
  if(first.lookups||item.lookups)first.lookups=mergeLookups(first.lookups||[],item.lookups||[]);
  return false
 })
}
function mergeList(base,mine,theirs,label,conflicts){
 const B=keyed(base),M=keyed(mine),T=keyed(theirs),kept=new Map();
 for(const key of new Set([...M.keys(),...T.keys()])){
  const before=B.get(key),my=M.get(key),their=T.get(key);
  if(M.has(key)&&T.has(key))kept.set(key,mergeValue(before,my,their,[label,itemLabel(my)].filter(Boolean).join(" › "),conflicts));
  /* Removed on one side: honour it unless the other side added or edited the item. Looking it up is not an edit. */
  else if(!B.has(key)||!same(withoutLookups(before),withoutLookups(M.has(key)?my:their)))kept.set(key,M.has(key)?my:their)
 }
 const order=items=>[...items.keys()].filter(key=>B.has(key)).join("\n");
 const mineReordered=order(M)!==[...B.keys()].filter(key=>M.has(key)).join("\n");
 const [first,second]=mineReordered?[M,T]:[T,M];
 const keys=[...first.keys()].filter(key=>kept.has(key));
 const secondKeys=[...second.keys()];
 secondKeys.forEach((key,index)=>{
  if(!kept.has(key)||keys.includes(key))return;
  let at=0;for(let i=index-1;i>=0;i--){const found=keys.indexOf(secondKeys[i]);if(found>=0){at=found+1;break}}
  keys.splice(index===0?0:at,0,key)
 });
 return dropRepeatedIocs(keys.map(key=>kept.get(key)))
}
function mergeValue(base,mine,theirs,label,conflicts){
 if(same(mine,theirs)||same(base,theirs))return mine;
 if(same(base,mine))return theirs;
 if(Array.isArray(mine)&&Array.isArray(theirs))return mergeList(Array.isArray(base)?base:[],mine,theirs,label,conflicts);
 if(isObject(mine)&&isObject(theirs)){
  const from=isObject(base)?base:{},merged={};
  for(const key of new Set([...Object.keys(theirs),...Object.keys(mine)])){
   if(TIMES.has(key)){merged[key]=Math.max(Number(mine[key])||0,Number(theirs[key])||0);continue}
   // The formatting of a note goes with its text. If the other text is chosen, the note is shown without it.
   if(key==="html"){merged[key]=same(from.text,mine.text)&&same(from.html,mine.html)?theirs[key]:mine[key];continue}
   if(key==="lookups"&&isIoc(mine)){merged[key]=mergeLookups(mine[key]||[],theirs[key]||[]);continue}
   /* Two people may add the same thing from different places. Either place will do, so nobody is asked. */
   if(key==="origin"){merged[key]=theirs[key]||mine[key];continue}
   const before=conflicts.length,value=mergeValue(from[key],mine[key],theirs[key],[label,key.replaceAll("_"," ")].filter(Boolean).join(" › "),conflicts);
   if(value!==undefined)merged[key]=value;
   if(conflicts.length>before&&!conflicts[conflicts.length-1].apply)conflicts[conflicts.length-1].apply=choice=>{merged[key]=choice}
  }
  return merged
 }
 conflicts.push({label,mine,theirs});
 return mine
}
function mergeVersions(base,mine,theirs){
 const conflicts=[];
 const value=mergeValue(structuredClone(base),structuredClone(mine),structuredClone(theirs),"",conflicts);
 return{value,conflicts}
}
const exported={mergeVersions,sameContent:same,iocId,mergeLookups};
if(typeof module!=="undefined"&&module.exports)module.exports=exported;else Object.assign(root,exported);
})(globalThis);
