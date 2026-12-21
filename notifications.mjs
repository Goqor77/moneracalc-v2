import {randomUUID} from 'node:crypto';
const KEEP=7*86400000;
const valid=x=>x&&typeof x.id==='string'&&Number.isFinite(x.ts)&&x.ts>Date.now()-KEEP;
export async function addNotice(env,uid,kind,title,text,extra={}){
 const key='notice:v1:'+uid,old=await env.DB.get(key,'json')||[];
 const item={id:'event:'+randomUUID(),ts:Date.now(),kind,title,text:String(text).slice(0,500),...extra};
 await env.DB.put(key,JSON.stringify([...old.filter(valid).slice(-149),item]),{expirationTtl:7*86400});
}
export function notificationRoutes({json,readToken,getDb}){return async(env,req)=>{
 const tk=await readToken(env,req,true);if(tk?.denied)return json(env,{error:tk.denied},403);
 if(!tk||!(tk.r==='u'||tk.r==='a'&&tk.s==='admin'))return json(env,{error:'unauthorized'},401);
 const id=tk.s,root=id==='admin',key='notice:read:'+id;
 const [events,stored,chatMarks,seen,bank,db]=await Promise.all([env.DB.get('notice:v1:'+id,'json'),env.DB.get('msgs','json'),env.DB.get('chat:seen:'+id,'json'),env.DB.get(key,'json'),env.DB.get('banks:global:v1','json'),root?getDb(env):null]);
 const items=(events||[]).filter(valid).map(x=>({...x}));
 for(const m of stored?.list||[]){if(!valid(m))continue;
  if(root&&m.to==='admin'&&m.from!=='admin'){
   const u=db.users.find(x=>x.id===m.from);if(!u)continue;
   items.push({id:'msg:'+m.id,ts:m.ts,kind:'chat',title:'Сообщение от '+u.first+' '+u.last,text:String(m.text||'Фото').slice(0,500),target:m.from,chatRead:m.ts<=(chatMarks?.[m.from]||0)});
  }else if(!root&&m.from==='admin'&&(m.to===id||m.to==='all')){
   items.push({id:'msg:'+m.id,ts:m.ts,kind:m.to==='all'?'announcement':'chat',title:m.to==='all'?'Объявление администрации':'Служба поддержки',text:String(m.text||'Фото').slice(0,500),chatRead:m.to===id&&m.ts<=(chatMarks?.[id]||0)});
  }
 }
 if(!root&&bank?.updatedAt>Date.now()-KEEP)items.push({id:'banks:'+bank.revision,ts:bank.updatedAt,kind:'banks',title:'Обновление банков',text:'Администрация обновила общий список банков.'});
 items.sort((a,b)=>b.ts-a.ts);const all=items.slice(0,200),read=new Set((seen||[]).filter(x=>typeof x==='string'));
 if(req.method==='POST'){
  let b;try{b=await req.json()}catch{return json(env,{error:'bad_request'},400)}
  if(b?.all===true){for(const x of all)read.add(x.id)}else if(Array.isArray(b?.ids)&&b.ids.length<=200){const allowed=new Set(all.map(x=>x.id));for(const x of b.ids)if(allowed.has(x))read.add(x)}else return json(env,{error:'bad_request'},400);
  const kept=items.filter(x=>read.has(x.id)).map(x=>x.id).slice(0,1200);await env.DB.put(key,JSON.stringify(kept),{expirationTtl:7*86400});
 }
 const result=all.map(({chatRead,...x})=>({...x,read:!!chatRead||read.has(x.id)}));return json(env,{items:result,unread:result.filter(x=>!x.read).length});
};}
