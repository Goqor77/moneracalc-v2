import {commands,commandText,extraHelp,extraAdminHelp} from './telegram-commands.mjs';
import {timingSafeEqual,randomUUID,createHash} from 'node:crypto';
import {settings,signals,saveSignals,removeSignal,testSignal} from './p2p.mjs';
// Server-only Telegram integration. No bot credentials returned to browsers.
export async function telegramAccountNotice(env,id,action){
 const labels={block:'Ваш аккаунт заблокирован администрацией.',unblock:'Ваш аккаунт разблокирован.',grant:'Вам предоставлены права администратора.',revoke_admin:'Ваши права администратора отозваны.'};
 if(!labels[action])return;
 const state=await env.DB.get('telegram:v2','json');
 if(state?.enabled&&state.links?.[id]&&env.TELEGRAM_BOT_TOKEN)await botCall(env,'sendMessage',{chat_id:state.links[id].chat,text:labels[action]});
}
const alias=id=>'monera_'+createHash('sha256').update(String(id)).digest('hex').slice(0,16);
const userHelp = `📖 Monera — помощь пользователю

КОМАНДЫ
/start — инструкция по подключению или проверка существующей привязки. Для новой привязки откройте сайт Monera → «Подключиться к Telegram» → Start по полученной ссылке. Ссылка действует 10 минут.
/help — эта справка.
/off — отключить Telegram от аккаунта и удалить активный P2P-сигнал. Для повторного подключения используйте сайт.

ВОЗМОЖНОСТИ
📝 Заметки: сохраняйте расчёты и заметки на сайте, чтобы отправлять их в Telegram. Изменения отправленных заметок выполняются на сайте.
🔔 P2P: на сайте откройте Binance P2P → «Мой сигнал». Укажите порог курса, сумму, банки и тихие часы. Там же можно проверить сигнал или выключить его. Автоматическая проверка настроена на каждую минуту; доставка зависит от доступности сервера.
💬 Поддержка: нажмите значок гарнитуры на сайте, отправьте текст или фотографию. Ответ администратора появится в чате сайта и, если возможно, в Telegram. Можно также писать текст или отправлять фото прямо в этот бот: сообщения появятся в чате поддержки сайта.
📢 Уведомления: получайте сообщения администрации и уведомления об изменении статуса аккаунта.

Настройки, история и управление аккаунтом доступны на сайте. Не отправляйте боту пароли и секретные ключи.`;
const adminHelp = `🛡 Monera — помощь главному администратору

КОМАНДЫ
/start — проверка привязки Telegram или инструкция по подключению через сайт.
/help — эта справка администратора.
/people — список активных пользователей с подключённым Telegram и их уникальными @monera_… псевдонимами.
/off — отключить собственный Telegram и удалить собственный P2P-сигнал. Вы перестанете получать сообщения поддержки до повторного подключения через сайт.

ОТВЕТЫ И ЛИЧНЫЕ СООБЩЕНИЯ
↩️ Свайпните сообщение поддержки (или подтверждение предыдущего ответа) и отправьте текст либо фотографию. Получатель определяется исходным сообщением; привязка ответа действует 7 дней.
@псевдоним текст — отправить личное сообщение без исходного обращения. Например: скопируйте псевдоним из /people, затем добавьте пробел и текст. Можно указать актуальный Telegram @username, если он однозначно совпадает с привязанным аккаунтом.
📷 Для фото без исходного сообщения укажите @псевдоним в начале подписи. Для фото в ответе достаточно свайпа. При ответе свайпом упоминание не меняет получателя.
✅ Бот подтверждает отправку; если получатель не найден, проверьте /people. Заблокированные аккаунты исключены из получателей.

ЧЕРЕЗ АДМИН-ПАНЕЛЬ САЙТА
• Массовая рассылка и личные сообщения, включая фото.
• Просмотр подключений Telegram, включение и выключение интеграции, диагностика Webhook.
• Управление аккаунтами, правами и блокировками; системные уведомления отправляются подключённым пользователям.
• История переписки (текст и отметка о фото), резервные копии и настройки приложения.
• Настройки P2P-сигналов и заметок — через сайт, не через команды бота.

Административные команды доступны только Telegram, привязанному к главному администратору. Не публикуйте токен бота или пароли.`;
async function botCall(env,method,body={}){
 try{const multipart=body instanceof FormData;const r=await fetch('https://api.telegram.org/bot'+env.TELEGRAM_BOT_TOKEN.trim()+'/'+method,{method:'POST',...(multipart?{body}:{headers:{'content-type':'application/json'},body:JSON.stringify(body)}),signal:AbortSignal.timeout(12000)});return await r.json()}catch{return {ok:false}}
}
async function record(env,from,to,text,photo=false,id=randomUUID(),extra={}){
 const m=await env.DB.get('msgs','json')||{list:[],adminSeen:0};
 if(m.list.some(x=>x.id===id))return;
 m.list=m.list.filter(x=>x.ts>Date.now()-7*86400000).slice(-999);
 m.list.push({id,ts:Date.now(),from,to,text:text+(photo&&!extra.image?' [Фото в Telegram]':''),...extra});await env.DB.put('msgs',JSON.stringify(m));
}
function photoBytes(b){
 if(!b.photo)return null;
 const m=/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(b.photo);
 if(!m||m[2].length>850000)throw Error('invalid_photo');
 const bytes=Buffer.from(m[2],'base64');if(!bytes.length||bytes.length>600000)throw Error('invalid_photo');
 return {bytes,type:'image/'+m[1],ext:m[1]};
}
async function deliver(env,chat,text,photo){
 if(!photo)return botCall(env,'sendMessage',{chat_id:chat,text});
 const form=new FormData();form.set('chat_id',chat);form.set('caption',text.slice(0,1024));form.set('photo',new Blob([photo.bytes],{type:photo.type}),'photo.'+photo.ext);return botCall(env,'sendPhoto',form);
}
export function telegramRoutes({json,readToken,getDb}) {
 return async function route(env,req,url){
  if(url.pathname==='/telegram/webhook'&&req.method==='POST'){
   const expected=env.TELEGRAM_WEBHOOK_SECRET||'',provided=req.headers.get('x-telegram-bot-api-secret-token')||'';
   if(!/^[A-Za-z0-9_-]{32,256}$/.test(expected)||Buffer.byteLength(provided)!==Buffer.byteLength(expected)||!timingSafeEqual(Buffer.from(expected),Buffer.from(provided)))return json(env,{error:'forbidden'},403);
   const u=await req.json(),m=u.message, state=await env.DB.get('telegram:v2','json');
   if(!state?.enabled||!m||m.chat?.type!=='private'||!Number.isSafeInteger(u.update_id))return json(env,{ok:true});
   const key='telegram:update:'+u.update_id;if(await env.DB.get(key,'json'))return json(env,{ok:true});
   const db=await getDb(env),active=new Set(['admin',...db.users.filter(x=>!x.blocked).map(x=>x.id)]),chat=String(m.chat.id),text=String(m.text||m.caption||'').slice(0,4000);
   const save=()=>env.DB.put('telegram:v2',JSON.stringify(state));
   const command=new RegExp('^/(help|people|off|'+commands+')(?:@[A-Za-z0-9_]+)?\\s*$','i').exec(text.trim())?.[1].toLowerCase();
   const isRoot=chat===state.links?.admin?.chat;
   const startCommand=/^\/start(?:@[A-Za-z0-9_]+)?(?:\s+(.*))?$/i.exec(text.trim());
   if(startCommand){
    const code=startCommand[1]||'', linked=Object.entries(state.links||{}).find(([id,v])=>active.has(id)&&v.chat===chat);
    const id=/^m[a-f0-9]{48}$/.test(code)?Object.keys(state.pending||{}).find(k=>active.has(k)&&state.pending[k].code===code&&state.pending[k].expires>Date.now()):null;
    let answer;
    if(id&&linked&&linked[0]!==id)answer='Этот Telegram уже связан с другим аккаунтом Monera. Сначала отвяжите его в настройках того аккаунта.';
    else if(id){state.links[id]={chat,tg:String(m.from?.username||'')};delete state.pending[id];await save();answer='Monera: Telegram подключён. Вернитесь на сайт.';}
    else if(!code&&linked)answer='Monera: Telegram уже подключён. Вернитесь на сайт.';
    else if(code)answer='Ссылка подключения недействительна или истекла. Вернитесь на сайт Monera и нажмите «Подключиться к Telegram» ещё раз.';
    else answer='Чтобы связать Telegram с вашим аккаунтом, откройте сайт Monera, войдите и нажмите «Подключиться к Telegram». Затем нажмите Start по новой ссылке.';
    const sent=await botCall(env,'sendMessage',{chat_id:chat,text:answer});
    if(!sent.ok)return json(env,{error:'telegram_failed'},502);
   }
   else if(command==='help'){
    const sent=await botCall(env,'sendMessage',{chat_id:chat,text:isRoot?adminHelp+extraHelp+extraAdminHelp:userHelp+extraHelp});
    if(!sent.ok)return json(env,{error:'telegram_failed'},502);
   }
   else if(command&&commands.split('|').includes(command)){
    const id=isRoot?'admin':Object.entries(state.links||{}).find(([id,v])=>active.has(id)&&v.chat===chat)?.[0];
    let answer;try{answer=await commandText(env,command,{id,root:isRoot,db})}catch{answer='Не удалось получить данные. Повторите позже.';}
    await botCall(env,'sendMessage',{chat_id:chat,text:answer.slice(0,4000)});
   }
   else if(command==='off'){let removed=false;for(const id of Object.keys(state.links||{}))if(state.links[id].chat===chat){delete state.links[id];await removeSignal(env,id);removed=true}await save();await botCall(env,'sendMessage',{chat_id:chat,text:removed?'Telegram отключён. Ваш P2P-сигнал удалён. Для повторного подключения откройте сайт Monera.':'Telegram не подключён. Инструкция: /help.'});}
   else if(command==='people'&&!isRoot){await botCall(env,'sendMessage',{chat_id:chat,text:'Команда недоступна. Список ваших команд: /help.'});}
   else if(isRoot){
    let targetId=null, replyText=text;
    const mention=/^@([A-Za-z0-9_]+)(?:\s+|$)/.exec(text);
    if(m.reply_to_message&&command!=='people'){
     const ref=await env.DB.get('telegram:reply:'+m.reply_to_message.message_id,'json');
     if(ref&&ref.chat===chat&&ref.bot===state.bot&&active.has(ref.uid)&&ref.uid!=='admin')targetId=ref.uid;
     // Reply takes priority; explicit mentions cannot redirect a reply.
    }else if(mention){
     const name=mention[1].toLowerCase();
     const candidates=Object.entries(state.links||{}).filter(([id,v])=>id!=='admin'&&active.has(id)&&v.chat&&(alias(id)===name||String(v.tg||'').toLowerCase()===name));
     const matches=[];
     for(const [id,v] of candidates){
      if(alias(id)===name){matches.push(id);continue;}
      const info=await botCall(env,'getChat',{chat_id:v.chat});
      if(info.ok&&String(info.result?.id)===String(v.chat)&&String(info.result?.username||'').toLowerCase()===name)matches.push(id);
     }
     if(matches.length===1)targetId=matches[0];
     replyText=text.slice(mention[0].length).trim();
    }else if(command==='people'){
     const rows=db.users.filter(v=>active.has(v.id)&&state.links[v.id]?.chat).map(v=>`${v.first} ${v.last} — @${alias(v.id)}`);
     let chunk='Подключённые пользователи:\n';
     for(const row of rows){if(chunk.length+row.length>3500){await botCall(env,'sendMessage',{chat_id:chat,text:chunk});chunk='';}chunk+=row+'\n';}
     await botCall(env,'sendMessage',{chat_id:chat,text:rows.length?chunk:'Нет подключённых пользователей.'});
    }
    if(targetId&&(replyText||m.photo?.length)){
     const target=state.links[targetId]?.chat;
     const r=!target?{ok:true}:m.photo?.length?await botCall(env,'sendPhoto',{chat_id:target,photo:m.photo.at(-1).file_id,caption:('Ответ администратора\n'+replyText).slice(0,1024)}):await botCall(env,'sendMessage',{chat_id:target,text:('Ответ администратора\n'+replyText).slice(0,4000)});
     await record(env,'admin',targetId,replyText,!!m.photo?.length,'tg-update-'+u.update_id,m.photo?.length?{image:{file:m.photo.at(-1).file_id}}:{});
     const user=db.users.find(v=>v.id===targetId);
     const confirmation=await botCall(env,'sendMessage',{chat_id:chat,text:(r.ok?'✅ Ответ сохранён: ':'⚠️ Ответ сохранён на сайте, Telegram не доставлен: ')+user.first+' '+user.last+' (@'+alias(targetId)+')'});
     if(confirmation.ok)await env.DB.put('telegram:reply:'+confirmation.result.message_id,JSON.stringify({uid:targetId,chat,bot:state.bot}),{expirationTtl:7*86400});
    }else if(command!=='people')await botCall(env,'sendMessage',{chat_id:chat,text:targetId?'Введите текст или прикрепите фото.':'Получатель не найден. Ответьте свайпом на сообщение поддержки или используйте @псевдоним текст. Список: /people.'});
   }
   else if(!text.startsWith('/')&&(text||m.photo?.length)){
    const linked=Object.entries(state.links||{}).find(([id,v])=>id!=='admin'&&active.has(id)&&v.chat===chat);
    if(linked){const [id]=linked;const mid='tg-update-'+u.update_id;await record(env,id,'admin',text,!!m.photo?.length,mid,m.photo?.length?{image:{file:m.photo.at(-1).file_id}}:{});
     if(state.links?.admin?.chat){const dest=state.links.admin.chat;const label='✉️ '+(db.users.find(x=>x.id===id)?.first||'')+' '+(db.users.find(x=>x.id===id)?.last||'')+'\n@'+alias(id)+'\n\n'+text;const r=m.photo?.length?await botCall(env,'sendPhoto',{chat_id:dest,photo:m.photo.at(-1).file_id,caption:label.slice(0,1024)}):await botCall(env,'sendMessage',{chat_id:dest,text:label.slice(0,4000)});if(r.ok)await env.DB.put('telegram:reply:'+r.result.message_id,JSON.stringify({uid:id,chat:dest,bot:state.bot}),{expirationTtl:7*86400});}
     await botCall(env,'sendMessage',{chat_id:chat,text:'Сообщение сохранено в чате поддержки.'});
    }else await botCall(env,'sendMessage',{chat_id:chat,text:'Подключите аккаунт через сайт Monera. /help'});
   }
   await env.DB.put(key,'true',{expirationTtl:2*86400});return json(env,{ok:true});
  }
  const tk=await readToken(env,req); if(!tk)return json(env,{error:'unauthorized'},401);
  const admin=tk.r==='a', uid=tk.s, token=env.TELEGRAM_BOT_TOKEN?.trim();
  const db=await getDb(env), active=new Set(['admin',...db.users.filter(u=>!u.blocked).map(u=>u.id)]);
  const state=await env.DB.get('telegram:v2','json')||{enabled:true,bot:'',links:{},pending:{},offset:0};
  const save=()=>env.DB.put('telegram:v2',JSON.stringify(state));
  const call=async(method,body={})=>{try{const r=await fetch('https://api.telegram.org/bot'+token+'/'+method,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(7000)});return await r.json()}catch{return {ok:false}}};
  const err=(error,status=400)=>json(env,{error},status);
  const ok=obj=>json(env,{ok:true,...obj});
  const path=url.pathname, method=req.method;
  let b={};if(method==='POST')try{b=await req.json()}catch{return err('bad_request')}
  if(path.startsWith('/telegram/chat/')){
   return chatRoute({env,req,url,tk,db,state,b,ok,err});
  }
  if(path==='/telegram/config'&&method==='POST'){
   if(uid!=='admin')return err('forbidden',403);
   if(b.enabled===false){state.enabled=false;await save();return ok({enabled:false})}
   if(!token)return err('token_missing');
   const who=await call('getMe');if(!who.ok||!who.result?.username)return err('bot_invalid');
   if(uid!=='admin')return err('forbidden',403);
   const secret=env.TELEGRAM_WEBHOOK_SECRET||'',base=env.PUBLIC_BASE_URL||'';
   if(!/^[A-Za-z0-9_-]{32,256}$/.test(secret)||!/^https:\/\/[^/]+\/?$/.test(base))return err('webhook_config_missing');
   const hookUrl=base.replace(/\/$/,'')+'/telegram/webhook';
   const hook=await call('getWebhookInfo');if(!hook.ok)return err('telegram_failed',502);
   if(hook.result?.url&&hook.result.url!==hookUrl)return err('bot_has_webhook');
   const registered=await call('setWebhook',{url:hookUrl,secret_token:secret,allowed_updates:['message']});if(!registered.ok)return err('telegram_failed',502);
   if(state.bot!==who.result.username){state.links={};state.pending={};state.offset=0;await saveSignals(env,{});}
   state.bot=who.result.username;state.enabled=true;await save();return ok({enabled:true,bot:state.bot});
  }
  if(path==='/telegram/webhook-status'&&method==='GET'){
   if(uid!=='admin')return err('forbidden',403);
   if(!token)return err('token_missing');
   const secret=env.TELEGRAM_WEBHOOK_SECRET||'',base=env.PUBLIC_BASE_URL||'';
   if(!/^[A-Za-z0-9_-]{32,256}$/.test(secret)||!/^https:\/\/[^/]+\/?$/.test(base))return err('webhook_config_missing');
   const hook=await call('getWebhookInfo');if(!hook.ok)return err('telegram_failed',502);
   const who=await call('getMe');if(!who.ok||!who.result?.username)return err('bot_invalid');
   const info=hook.result||{},expected=base.replace(/\/$/,'')+'/telegram/webhook';
   const message=String(info.last_error_message||'');
   const match=message.match(/(?:HTTP|response[^:]*:?)\s*(?:error\s*)?(\d{3})/i);
   return ok({enabled:!!state.enabled,registered:!!info.url,correctUrl:info.url===expected,botMatches:state.bot===who.result.username,pending:Number(info.pending_update_count)||0,lastErrorAt:Number(info.last_error_date)||0,lastErrorCode:match?Number(match[1]):null});
  }
  const enabled=!!(token&&state.enabled&&state.bot);
  if(path==='/telegram/status'&&method==='GET'){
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
  const text=typeof b.text==='string'?b.text.trim().slice(0,4000):'';let photo=null;try{photo=photoBytes(b)}catch{return err('invalid_photo')}if(!text&&!(photo&&['/telegram/support','/telegram/broadcast'].includes(path)))return err('empty_text');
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
   const chat=state.links.admin.chat;
   const r=await deliver(env,chat,('✉️ '+u.first+' '+u.last+'\n@'+alias(uid)+'\n\n'+text).slice(0,4000),photo);
   if(!r.ok)return err('telegram_failed',502);
   await env.DB.put('telegram:reply:'+r.result.message_id,JSON.stringify({uid,chat,bot:state.bot}),{expirationTtl:7*86400});await record(env,uid,'admin',text,!!photo);return ok({});
  }
  if(path==='/telegram/broadcast'){
   if(!admin)return err('forbidden',403);
   // A single recipient per request avoids blocking the API with a long broadcast.
   const id=String(b.target||'');if(id==='admin'||!active.has(id)||!state.links[id])return err('not_connected');
   const r=await deliver(env,state.links[id].chat,('📢 Сообщение от админа\n\n'+text).slice(0,4000),photo);if(!r.ok)return err('telegram_failed',502);await record(env,'admin',id,text,!!photo);return ok({});
  }
  return err('not_found',404);
 };
}

// The website chat works independently of the Telegram integration.
async function chatRoute({env,req,url,tk,db,state,b,ok,err}){
 const root=tk.r==='a'&&tk.s==='admin', uid=tk.s, now=Date.now();
 if(!root&&tk.r!=='u')return err('forbidden',403);
 const path=url.pathname, method=req.method;
 const stored=await env.DB.get('msgs','json')||{list:[]};
 const list=(stored.list||[]).filter(x=>x.ts>now-7*86400000);
 const marks=await env.DB.get('chat:seen:'+uid,'json')||{};
 const own=id=>list.filter(x=>(x.from===id&&x.to==='admin')||(x.from==='admin'&&x.to===id));
 const inbound=(x,id)=>root?x.from===id:x.from==='admin';
 const unread=id=>own(id).filter(x=>inbound(x,id)&&x.ts>(marks[id]||0)).length;
 if(path==='/telegram/chat/threads'&&method==='GET'){
  const people=root?db.users:[db.users.find(x=>x.id===uid)].filter(Boolean);
  const threads=people.map(u=>{const last=own(u.id).at(-1);return {id:u.id,name:[u.first,u.last].join(' '),blocked:!!u.blocked,unread:unread(u.id),last:last?{text:last.text,ts:last.ts}:null};}).sort((a,b)=>(b.last?.ts||0)-(a.last?.ts||0));
  return ok({threads,unread:threads.reduce((n,t)=>n+t.unread,0)});
 }
 const id=root?String(url.searchParams.get('id')||b.target||''):uid;
 const target=db.users.find(x=>x.id===id);
 if(!target)return err('not_found',404);
 const thread=own(id);
 if(path==='/telegram/chat/thread'&&method==='GET')return ok({messages:thread.map(x=>({id:x.id,ts:x.ts,text:x.text,dir:(root?x.from==='admin':x.from===id)?'out':'in',image:!!x.image})),blocked:!!target.blocked,unread:unread(id)});
 if(path==='/telegram/chat/seen'&&method==='POST'){
  const last=thread.filter(x=>inbound(x,id)&&x.ts<=Number(b.through||0)).at(-1);if(last&&last.ts>(marks[id]||0)){marks[id]=last.ts;await env.DB.put('chat:seen:'+uid,JSON.stringify(marks));}return ok({});
 }
 if(path==='/telegram/chat/image'&&method==='GET'){
  const m=thread.find(x=>x.id===url.searchParams.get('message'));if(!m?.image)return err('not_found',404);
  if(m.image.key){const data=await env.DB.get(m.image.key,'json');return data?ok({photo:data}):err('not_found',404);}
  if(m.image.file&&env.TELEGRAM_BOT_TOKEN){try{const f=await botCall(env,'getFile',{file_id:m.image.file});const fp=f.result?.file_path;if(!f.ok||!fp||!/^photos\/[\w.-]+$/.test(fp)||f.result.file_size>2000000)return err('image_unavailable',404);const r=await fetch('https://api.telegram.org/file/bot'+env.TELEGRAM_BOT_TOKEN.trim()+'/'+fp,{signal:AbortSignal.timeout(10000)});if(!r.ok)return err('image_unavailable',502);const bytes=Buffer.from(await r.arrayBuffer());if(bytes.length>2000000)return err('image_unavailable',413);return ok({photo:'data:image/jpeg;base64,'+bytes.toString('base64')});}catch{return err('image_unavailable',502)}}
  return err('not_found',404);
 }
 if(path==='/telegram/chat/send'&&method==='POST'){
  if(target.blocked)return err('blocked',403);
  const text=typeof b.text==='string'?b.text.trim().slice(0,4000):'';
  let photo;try{photo=photoBytes(b)}catch{return err('invalid_photo');}
  if(!text&&!photo)return err('empty_text');
  const nonce=String(b.nonce||'');if(!/^[a-f0-9-]{36}$/i.test(nonce))return err('bad_request');
  const mid='webchat-'+uid+'-'+nonce;if(thread.some(x=>x.id===mid))return ok({duplicate:true});
  const from=root?'admin':id,to=root?id:'admin';
  if(list.some(x=>x.from===from&&x.to===to&&now-x.ts<1000))return err('too_fast',429);
  let extra={};if(photo){if(list.filter(x=>x.image?.key).length>=50)return err('photo_limit',429);const key='chat:image:'+mid;await env.DB.put(key,JSON.stringify(b.photo),{expirationTtl:7*86400});extra={image:{key}};}
  await record(env,from,to,text,!!photo,mid,extra);
  let telegram='not_connected';const chat=state.enabled&&env.TELEGRAM_BOT_TOKEN&&state.links?.[to]?.chat;
  if(chat){const label=root?'Ответ администратора\n':'✉️ '+target.first+' '+target.last+'\n@'+alias(id)+'\n\n';const r=await deliver(env,chat,(label+text).slice(0,4000),photo);telegram=r.ok?'sent':'failed';if(r.ok&&!root)await env.DB.put('telegram:reply:'+r.result.message_id,JSON.stringify({uid:id,chat,bot:state.bot}),{expirationTtl:7*86400});}
  return ok({telegram});
 }
 return err('not_found',404);
}
