"use strict";
/* The small text editor of the Knowledge Base and the investigator notes: its buttons, and which HTML it keeps. */
(root=>{
const BLOCKS=new Set(["P","H2","H3","LI","BLOCKQUOTE"]),INLINE=new Set(["B","STRONG","I","EM","U","S"]);
const DROPPED=new Set(["SCRIPT","STYLE","IFRAME","OBJECT","SVG","MATH","TEMPLATE"]);
const escaped=text=>text.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
const parsed=html=>new DOMParser().parseFromString(`<body>${html}</body>`,"text/html").body;
/* Only the tags that the buttons make, without attributes. Text can come from a pasted page or someone else's case. */
function cleanHtml(html){
 const clean=node=>{
  if(node.nodeType==Node.TEXT_NODE)return escaped(node.nodeValue||"");
  if(node.nodeType!=Node.ELEMENT_NODE||DROPPED.has(node.tagName.toUpperCase()))return"";
  const inside=[...node.childNodes].map(clean).join(""),name=node.tagName=="STRIKE"||node.tagName=="DEL"?"S":node.tagName;
  // The browser puts a new list inside the paragraph it was made from.
  if(name=="DIV"||name=="P")return[...node.children].some(child=>["DIV","P","H2","H3","UL","OL","BLOCKQUOTE"].includes(child.tagName))?inside:inside||name=="DIV"?`<p>${inside||"<br>"}</p>`:"";
  if(name=="BR")return"<br>";
  return BLOCKS.has(name)||INLINE.has(name)||name=="UL"||name=="OL"?`<${name.toLowerCase()}>${inside}</${name.toLowerCase()}>`:inside
 };
 return[...parsed(html).childNodes].map(clean).join("")
}
const textHtml=text=>String(text||"").split(/\r?\n/).map(line=>`<p>${escaped(line)||"<br>"}</p>`).join("");
/* The same text without formatting: a line for each paragraph, and list items with a dash or a number. */
function htmlText(html){
 const lines=[];let line=null,marked=false;
 const end=()=>{if(line!==null&&!marked){lines.push(line);line=null}};
 const read=(node,depth)=>{
  if(node.nodeType==Node.TEXT_NODE){const text=node.nodeValue.replace(/[\s\u00a0]+/g," ");if(line===null&&!text.trim())return;line=(line??"")+text;marked=false;return}
  if(node.nodeType!=Node.ELEMENT_NODE)return;
  if(node.tagName=="BR"){line??="";marked=false;if(node.nextSibling)end();return}
  const list=node.tagName=="UL"||node.tagName=="OL",block=BLOCKS.has(node.tagName);
  if(list||block)end();
  if(node.tagName=="LI"){
   const items=[...node.parentElement.children].filter(child=>child.tagName=="LI");
   line="  ".repeat(Math.max(0,depth-1))+(node.parentElement.tagName=="OL"?`${items.indexOf(node)+1}. `:"- ");marked=true
  }
  for(const child of node.childNodes)read(child,depth+(list?1:0));
  if(node.tagName=="LI")marked=false;
  if(list||block)end()
 };
 for(const node of parsed(html).childNodes)read(node,0);
 end();return lines.join("\n").trim()
}
const TOOLS=[["bold","Bold (Ctrl+B)","<strong>B</strong>"],["italic","Italic (Ctrl+I)","<em>I</em>"],["underline","Underline (Ctrl+U)","<u>U</u>"],["strikeThrough","Strikethrough","<s>S</s>"],["insertUnorderedList","Bulleted list","• List"],["insertOrderedList","Numbered list","1. List"]];
/* `id` names the text box. Call `connectTextEditor` with the same id once this is on the page. */
const textEditorMarkup=(id,label,html,placeholder="")=>`<div class="text-tools" id="${id}-tools" role="toolbar" aria-label="Formatting">${TOOLS.map(([command,name,face])=>`<button type="button" data-command="${command}" title="${name}" aria-label="${name}">${face}</button>`).join("")}<select aria-label="Text style"><option value="p">Normal text</option><option value="h2">Large heading</option><option value="h3">Medium heading</option><option value="blockquote">Quote</option></select></div><div id="${id}" class="text-editor" contenteditable="true" role="textbox" aria-multiline="true" aria-label="${label}" data-placeholder="${placeholder}">${html||"<p><br></p>"}</div>`;
function connectTextEditor(id,changed){
 const editor=root.document.getElementById(id),tools=root.document.getElementById(id+"-tools"),style=tools.querySelector("select");let kept=null;
 const inside=()=>{const selection=getSelection();return selection?.rangeCount&&editor.contains(selection.anchorNode)&&editor.contains(selection.focusNode)?selection:null};
 const element=selection=>selection.anchorNode.nodeType==Node.ELEMENT_NODE?selection.anchorNode:selection.anchorNode.parentElement;
 const keep=()=>{const selection=inside();if(selection)kept=selection.getRangeAt(0).cloneRange()};
 const restore=()=>{editor.focus();if(kept&&editor.contains(kept.commonAncestorContainer)){const selection=getSelection();selection.removeAllRanges();selection.addRange(kept)}};
 const sync=()=>{
  const selection=inside();if(!selection)return;
  const block=element(selection)?.closest("h2,h3,blockquote");style.value=block&&editor.contains(block)?block.tagName.toLowerCase():"p";
  for(const button of tools.querySelectorAll("[data-command]"))button.setAttribute("aria-pressed",String(root.document.queryCommandState(button.dataset.command)))
 };
 const run=(command,value=null)=>{
  restore();root.document.execCommand("defaultParagraphSeparator",false,"p");
  // A quote can't be made from a quote or list, so "Normal text" first takes it out.
  if(command=="formatBlock"&&value!="<blockquote>"&&inside()&&element(getSelection())?.closest("blockquote"))root.document.execCommand("outdent");
  root.document.execCommand(command,false,value);keep();changed();sync()
 };
 tools.querySelectorAll("[data-command]").forEach(button=>{button.onmousedown=event=>{keep();event.preventDefault()};button.onclick=()=>run(button.dataset.command)});
 style.onpointerdown=style.onmousedown=keep;style.onchange=()=>run("formatBlock",`<${style.value}>`);
 editor.onfocus=()=>root.document.execCommand("defaultParagraphSeparator",false,"p");
 editor.oninput=()=>{changed();keep();sync()};editor.onmouseup=editor.onkeyup=()=>{keep();sync()};editor.onblur=keep;
 // A pasted page keeps its text and simple formatting, and never loads pictures from elsewhere.
 editor.onpaste=event=>{
  event.preventDefault();const html=event.clipboardData.getData("text/html"),text=event.clipboardData.getData("text/plain");
  if(html)root.document.execCommand("insertHTML",false,cleanHtml(html));else root.document.execCommand("insertText",false,text)
 };
 editor.ondrop=event=>event.preventDefault();
 // Enter at the end of a heading starts normal text.
 editor.onkeydown=event=>{
  if(event.key!="Enter"||event.shiftKey||event.ctrlKey)return;
  const selection=inside(),heading=selection?.isCollapsed&&element(selection)?.closest("h2,h3");if(!heading)return;
  const range=selection.getRangeAt(0),tail=root.document.createRange();tail.selectNodeContents(heading);tail.setStart(range.startContainer,range.startOffset);
  if(tail.toString())return;
  event.preventDefault();
  const paragraph=root.document.createElement("p"),next=root.document.createRange();paragraph.append(root.document.createElement("br"));heading.after(paragraph);
  next.setStart(paragraph,0);next.collapse(true);selection.removeAllRanges();selection.addRange(next);keep();changed();sync()
 };
 return editor
}
Object.assign(root,{cleanHtml,textHtml,htmlText,textEditorMarkup,connectTextEditor})
})(globalThis);
