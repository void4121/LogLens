const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path");
const {TOUR_STEPS,TOUR_OPENERS,tourPlace}=require("../static/tour.js"),{tourSample}=require("../static/tour-sample.js");
const page=fs.readFileSync(path.join(__dirname,"../static/index.html"),"utf8");
const tabs=[...page.match(/const TABS=(\[\[.*?\]\]);/)[1].matchAll(/\["(\w+)"/g)].map(match=>match[1]);

test("the tour visits every tab, and only tabs that exist",()=>{
 const visited=new Set(TOUR_STEPS.map(step=>step.at).filter(at=>!at.startsWith("#")));
 assert.deepEqual([...visited].sort(),[...tabs].sort())
});
/* Some tabs are drawn by a file of their own. */
const drawn=page+["findings","rules-page","audit"].map(name=>fs.readFileSync(path.join(__dirname,`../static/${name}.js`),"utf8")).join("");
test("every step points at something in the page and can be opened",()=>{
 for(const step of TOUR_STEPS){
  assert.ok(step.part&&step.title&&step.text,JSON.stringify(step));
  if(step.open)assert.ok(TOUR_OPENERS.includes(step.open),step.open);
  for(const [,kind,name] of (step.on||"").matchAll(/([#.])([\w-]+)/g))assert.match(drawn,kind=="#"?new RegExp(`id="${name}"|\\.id="${name}"`):new RegExp(`class="[^"]*\\b${name}\\b`),step.on);
  for(const [,name] of (step.on||"").matchAll(/\[([\w-]+)/g))assert.ok(drawn.includes(name),step.on)
 }
});
test("the steps of one part are together",()=>{
 const parts=TOUR_STEPS.map(step=>step.part).filter((part,index,all)=>part!=all[index-1]);
 assert.equal(parts.length,new Set(parts).size)
});
test("the page takes its API address from API_ROOT",()=>assert.doesNotMatch(page,/["'`]\/api\//));

test("the box goes beside the highlight, and always stays on the screen",()=>{
 const view={width:1000,height:700},size={width:360,height:240};
 assert.equal(tourPlace({left:20,top:100,right:300,bottom:200},view,size).left,320);
 assert.ok(tourPlace({left:700,top:100,right:980,bottom:200},view,size).left+size.width<700);
 assert.equal(tourPlace(null,view,size).light,null);
 assert.equal(tourPlace({left:0,top:900,right:100,bottom:950},view,size).light,null);
 for(const box of [{left:0,top:0,right:1000,bottom:700},{left:0,top:650,right:1000,bottom:2000},{left:0,top:0,right:1000,bottom:40},{left:0,top:300,right:1000,bottom:400}]){
  const {left,top}=tourPlace(box,view,size);
  assert.ok(left>=0&&left+size.width<=view.width&&top>=0&&top+size.height<=view.height,JSON.stringify(box))
 }
});

test("the sample is made up, and in the past",()=>{
 const now=Date.UTC(2026,11,24,1),text=JSON.stringify(tourSample(now));
 for(const [address] of text.matchAll(/[\w.-]+@[\w.-]+/g))assert.match(address,/@(example\.org|login-example\.net)$/);
 for(const [address] of text.matchAll(/\b\d{1,3}(\.\d{1,3}){3}\b/g))assert.match(address,/^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
 for(const [date] of text.matchAll(/20\d\d-\d\d-\d\d[T ]\d\d:\d\d:\d\d/g))assert.ok(Date.parse(date.replace(" ","T")+"Z")<now,date)
});
