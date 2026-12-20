import {settings,signals,saveSignals,removeSignal,testSignal} from './p2p.mjs';
// Server-only Telegram integration. No bot credentials returned to browsers.
export function telegramRoutes({json,readToken,getDb}) {
 let lastPoll=0;
 return async function route(env,req,url){
  const tk=await readToken(env,req); if(!tk)return json(env,{error:'unauthorized'},401);
  const admin=tk.r==='a', uid=admin?'admin':tk.s, token=env.TELEGRAM_BOT_TOKEN?.trim();
  const db=await getDb(env), active=new Set(['admin',...db.users.filter(u=>!u.blocked).map(u=>u.id)]);
  const state=await env.DB.get('telegram:v2','json')||{enabled:true,bot:'',links:{},pending:{},offset:0};
  const save=()=>env.DB.put('telegram:v2',JSON.stringify(state));
  const call=async(method,body={})=>{try{const r=await fetch('https://api.telegram.org/bot'+token+'/'+method,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(7000)});return await r.json()}catch{return {ok:false}}};
  const err=(error,status=400)=>json(env,{error},status);
  const ok=obj=>json(env,{ok:true,...obj});
  const path=url.pathname, method=req.method;
  let b={};if(method==='POST')try{b=await req.json()}catch{return err('bad_request')}
  if(path==='/telegram/config'&&method==='POST'){
   if(!admin)return err('forbidden',403);
   if(b.enabled===false){state.enabled=false;await save();return ok({enabled:false})}
   if(!token)return err('token_missing');
   const who=await call('getMe');if(!who.ok||!who.result?.username)return err('bot_invalid');
   const hook=await call('getWebhookInfo');if(!hook.ok||hook.result?.url)return err('bot_has_webhook');
   if(state.bot!==who.result.username){state.links={};state.pending={};state.offset=0;lastPoll=0;await saveSignals(env,{});}
   state.bot=who.result.username;state.enabled=true;await save();return ok({enabled:true,bot:state.bot});
  }
  const enabled=!!(token&&state.enabled&&state.bot);
  if(path==='/telegram/status'&&method==='GET'){
   if(enabled&&Object.values(state.pending).some(p=>p.expires>Date.now())&&Date.now()-lastPoll>3000){
    lastPoll=Date.now();const updates=await call('getUpdates',{offset:state.offset,limit:100,timeout:0,allowed_updates:['message']});
    if(updates.ok){for(const u of updates.result||[]){state.offset=Math.max(state.offset,u.update_id+1);const m=u.message;if(m?.chat?.type!=='private')continue;
     const chat=String(m.chat.id), text=String(m.text||'');
     if(text==='/off'){for(const id of Object.keys(state.links))if(state.links[id].chat===chat){delete state.links[id];await removeSignal(env,id)}continue;}
     const code=/^\/start (m[a-f0-9]{48})$/.exec(text)?.[1];if(!code)continue;
     const id=Object.keys(state.pending).find(k=>active.has(k)&&state.pending[k].code===code&&state.pending[k].expires>Date.now());if(!id)continue;
     // One Telegram chat per Monera account; never overwrite someone else's association.
     if(Object.entries(state.links).some(([k,v])=>k!==id&&active.has(k)&&v.chat===chat))continue;
     state.links[id]={chat,tg:String(m.from?.username||'')};delete state.pending[id];
    }await save();}
   }
   const links=Object.fromEntries(Object.entries(state.links).filter(([k])=>active.has(k)).map(([k,v])=>[k,{...v,name:k==='admin'?'Админ':db.users.find(u=>u.id===k)?.first+' '+db.users.find(u=>u.id===k)?.last}]));
   return ok({enabled,bot:enabled?state.bot:'',connected:enabled&&!!links[uid],support:enabled&&!!links.admin,...(admin?{links:enabled?links:{},signalCount:Object.entries(await signals(env)).filter(([id,a])=>enabled&&links[id]?.chat===a.chat&&a.bot===state.bot).length}:{})});
  }
  if(!enabled)return err('telegram_disabled',503);
  if(path==='/telegram/connect'&&method==='POST'){
   const code='m'+Array.from(crypto.getRandomValues(new Uint8Array(24)),x=>x.toString(16).padStart(2,'0')).join('');state.pending[uid]={code,expires:Date.now()+600000};await save();return ok({url:'https://t.me/'+state.bot+'?start='+code});
  }
  if(path==='/telegram/disconnect'&&method==='POST'){delete state.links[uid];delete state.pending[uid];await save();await removeSignal(env,uid);return ok({});}
  if(path==='/telegram/signal'||path==='/telegram/signal-test'){
   const link=state.links[uid];if(!link)return err('not_connected');
   const s=await signals(env),old=s[uid];
   if(method==='GET'&&path==='/telegram/signal'){const a=old&&old.chat===link.chat&&old.bot===state.bot?old:null;return ok({signal:a?{price:a.price,amount:a.amount,banks:a.banks,quiet:a.quiet,maxc:a.maxc,qon:a.qon}:null})}
   if(method!=='POST')return err('not_found',404);
   if(path==='/telegram/signal'&&b.enabled===false){await removeSignal(env,uid);return ok({signal:null})}
   let a;try{a=settings(b,path==='/telegram/signal')}catch{return err('invalid_signal')}
   if(path==='/telegram/signal-test'){try{return ok(await testSignal(env,a,link.chat,call))}catch{return err('rates_unavailable',502)}}
   s[uid]={...a,chat:link.chat,bot:state.bot,last:0,ts:0,rem:0};await saveSignals(env,s);return ok({signal:a});
  }
  if(method!=='POST')return err('not_found',404);
  const text=typeof b.text==='string'?b.text.trim().slice(0,4000):'';if(!text)return err('empty_text');
  if(path==='/telegram/note'){
   const link=state.links[uid];if(!link)return err('not_connected');
   const r=await call('sendMessage',{chat_id:link.chat,text});if(!r.ok)return err('telegram_failed',502);
   // Track message ownership server-side for future edits.
   await env.DB.put('telegram:msg:'+uid+':'+r.result.message_id,JSON.stringify({chat:link.chat,bot:state.bot}),{expirationTtl:30*86400});return ok({message_id:r.result.message_id});
  }
  if(path==='/telegram/edit'){
   const id=Number(b.message_id),link=state.links[uid];if(!Number.isSafeInteger(id)||!link)return err('not_connected');
   const owned=await env.DB.get('telegram:msg:'+uid+':'+id,'json');if(!owned||owned.chat!==link.chat||owned.bot!==state.bot)return err('forbidden',403);
   const r=await call('editMessageText',{chat_id:link.chat,message_id:id,text});return r.ok||/not modified/i.test(r.description||'')?ok({}):err('telegram_failed',502);
  }
  if(path==='/telegram/support'){
   if(admin||!state.links[uid]||!state.links.admin)return err('not_connected');const u=db.users.find(x=>x.id===uid);
   const r=await call('sendMessage',{chat_id:state.links.admin.chat,text:('✉️ '+u.first+' '+u.last+'\n\n'+text).slice(0,4000)});return r.ok?ok({}):err('telegram_failed',502);
  }
  if(path==='/telegram/broadcast'){
   if(!admin)return err('forbidden',403);
   // A single recipient per request avoids blocking the API with a long broadcast.
   const id=String(b.target||'');if(id==='admin'||!active.has(id)||!state.links[id])return err('not_connected');
   const r=await call('sendMessage',{chat_id:state.links[id].chat,text:('📢 Сообщение от админа\n\n'+text).slice(0,4000)});return r.ok?ok({}):err('telegram_failed',502);
  }
  return err('not_found',404);
 };
}
