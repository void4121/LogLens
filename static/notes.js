"use strict";
/* The investigator notes window: the notes of a case along a line, the newest first, and one of them to read and edit.
   `text` holds a note without formatting, for search, the timeline and AI import. `html` is only there when it is
   formatted, and only counts while it says the same as `text`, because a merge or an older version can change one. */
(root=>{
const get=id=>root.document.getElementById(id);
let picked="",query="",draft={caseId:"",html:""},shown="";
const notes=()=>C.notes_log=C.notes_log||[];
const pickedNote=()=>notes().find(note=>note.id===picked);
const htmlOf=note=>note.html&&htmlText(cleanHtml(note.html))===note.text.trim()?cleanHtml(note.html):textHtml(note.text);
/* What is saved for the HTML in the editor. */
function contentOf(html){const clean=cleanHtml(html),text=htmlText(clean);return{text,html:clean===textHtml(text)?"":clean}}
const store=(note,content)=>{note.text=content.text;if(content.html)note.html=content.html;else delete note.html};
const firstLine=note=>note.text.split("\n").find(line=>line.trim())||"Empty note";
const onTimeline=note=>(C.timeline||[]).find(({origin})=>origin?.from==="note"&&origin.target===note.id);
const rowHtml=note=>`<b>${esc(firstLine(note).slice(0,90))}</b>`;
function drawList(){
 const words=query.toLowerCase().split(/\s+/).filter(Boolean);let day="";
 const list=[...notes()].sort((a,b)=>b.ts-a.ts).filter(note=>words.every(word=>`${note.text} ${note.by||""}`.toLowerCase().includes(word)));
 get("notes-list").innerHTML=list.map(note=>{
  const stamp=fmtInDisplayZone(note.ts),today=stamp.slice(0,10),heading=today===day?"":`<li class="notes-day">${esc(today)}</li>`;day=today;
  return`${heading}<li class="notes-item"><button type="button" data-note-id="${esc(note.id)}" aria-current="${note.id===picked}"><time>${esc(stamp.slice(11,16))}</time><span>${rowHtml(note)}</span></button></li>`
 }).join("")||`<li class="sub">${notes().length?"No note fits this search.":"No notes yet."}</li>`;
 get("notes-order").hidden=list.length<2;
 get("notes-list").querySelectorAll("[data-note-id]").forEach(button=>button.onclick=()=>pick(button.dataset.noteId))
}
function drawEditor(){
 const note=pickedNote(),placed=note&&onTimeline(note);
 get("notes-editor").innerHTML=`<div class="notes-heading"><h2>${note?esc(fmtInDisplayZone(note.ts).replace(/\.\d{3}/,"")):"New note"}</h2>${note?.by?`<span class="sub">${esc(note.by)}</span>`:""}<span class="notes-actions">${note?`${placed?`<a class="btn" id="note-placed" href="#/case/${encodeURIComponent(CID)}/timeline?entry=${encodeURIComponent(placed.id)}">On the timeline</a>`:`<button type="button" id="note-place">Add to timeline</button>`}<button type="button" id="note-delete">Delete</button>`:""}</span></div>
 ${textEditorMarkup("note-text",note?"Note":"New note",note?htmlOf(note):draft.html,"What did you just find or do?")}
 <p>${note?`<span class="sub">Saved as you type.</span>`:`<button type="button" class="pri" id="note-add">Add note</button> <span class="sub">or press Ctrl+Enter</span>`}</p>`;
 shown=note?note.text+"\0"+(note.html||""):"";
 const editor=connectTextEditor("note-text",()=>{
  const content=contentOf(get("note-text").innerHTML),current=pickedNote();
  if(!current){draft.html=content.text?cleanHtml(get("note-text").innerHTML):"";empty();return}
  store(current,content);shown=current.text+"\0"+(current.html||"");dirty();empty();
  const row=[...get("notes-list").querySelectorAll("[data-note-id]")].find(row=>row.dataset.noteId===current.id);if(row)row.querySelector("span").innerHTML=rowHtml(current)
 });
 const empty=()=>editor.classList.toggle("empty",!editor.textContent.trim()&&!editor.querySelector("li,h2,h3,blockquote"));empty();
 editor.addEventListener("keydown",event=>{if(event.key==="Enter"&&event.ctrlKey&&!pickedNote()){event.preventDefault();add()}});
 if(!note){get("note-add").onclick=add;return}
 if(placed)get("note-placed").onclick=()=>get("case-notes-dialog").close();
 else get("note-place").onclick=()=>{
  const current=pickedNote();if(!current)return;
  C.timeline=C.timeline||[];C.timeline.push({id:uid(),ts:current.ts,title:"Note: "+firstLine(current).slice(0,70),detail:current.text,source:"analyst note",ev:null,origin:newOrigin("note",{target:current.id})});
  dirty();toast("Added to timeline");drawEditor()
 };
 get("note-delete").onclick=()=>{
  if(!root.confirm("Delete this note?"))return;
  C.notes_log=notes().filter(({id})=>id!==picked);picked="";dirty();rNotes(true)
 }
}
function add(){
 const content=contentOf(get("note-text").innerHTML);if(!content.text)return get("note-text").focus();
 const note={id:uid(),ts:Date.now(),by:author()};store(note,content);notes().push(note);draft.html="";picked="";query="";get("notes-search").value="";dirty();rNotes(true);get("note-text").focus()
}
function pick(id){picked=id;rNotes(true);get("note-text").focus({preventScroll:true})}
/* A coworker's changes redraw the window. What is being typed stays as it is unless that note itself changed. */
function rNotes(again=false){
 if(draft.caseId!==C.id){draft={caseId:C.id,html:""};picked="";query="";again=true}
 if(!get("notes-list")||!get("note-text"))again=true;
 if(!get("notes-list")){
  get("notes-content").innerHTML=`<div class="notes-layout"><div class="notes-side"><div class="notes-find"><button type="button" class="pri" id="note-new">＋ New note</button><input type="search" id="notes-search" placeholder="Search notes" aria-label="Search notes"></div><p class="notes-order" id="notes-order">Newest first</p><ol id="notes-list"></ol></div><div id="notes-editor"></div></div>`;
  get("note-new").onclick=()=>pick("");get("notes-search").oninput=event=>{query=event.target.value;drawList()}
 }
 get("notes-search").value=query;
 const note=pickedNote();if(picked&&!note){picked="";again=true}
 drawList();
 if(again||note&&shown!==note.text+"\0"+(note.html||""))drawEditor()
}
/* Opens the window, at a new note or at the one with this id. */
function openCaseNotes(id=""){
 for(const note of notes())if(!note.id)note.id=uid(); // made by an early version
 picked=id;query="";if(!get("case-notes-dialog").open)get("case-notes-dialog").showModal();
 rNotes(true);if(!id)get("note-text").focus()
}
get("case-notes-close").onclick=()=>get("case-notes-dialog").close();
Object.assign(root,{openCaseNotes,rNotes})
})(globalThis);
