import {addNotice} from './notifications.mjs';
const norm=x=>String(x??'').trim().toLowerCase();
const fmt=x=>Number(x).toLocaleString('ru-RU',{maximumFractionDigits:2});
const KEY='p2p:signals:v2', RATES='p2p:rates:v2', HIST='p2p:history:v2';
export function settings(b, required=true){
 const price=Number(b.price), amount=Number(b.amount??0),quiet=String(b.quiet??'');
 if(!Number.isFinite(price)||price<0||price>1e7||(required&&price<=0)||!Number.isFinite(amount)||amount<0||amount>1e12)throw Error('invalid_signal');
 if(quiet&&!/^(?:[0-9]|1[0-9]|2[0-3])-(?:[0-9]|1[0-9]|2[0-3])$/.test(quiet))throw Error('invalid_signal');
 if(!Array.isArray(b.banks)||b.banks.length>50||b.banks.some(x=>typeof x!=='string'||x.length>80))throw Error('invalid_signal');
 return {price,amount,banks:[...new Set(b.banks.map(x=>x.trim()).filter(Boolean))],quiet,maxc:b.maxc!==false,qon:b.qon!==false};
}
export function pickBest(buy,a){const want=a.banks.map(norm);return buy.filter(x=>(!a.amount||(x.min<=a.amount&&(!a.maxc||!x.max||a.amount<=x.max)))&&(!want.length||x.pay.some(p=>want.includes(norm(p))))).sort((x,y)=>x.price-y.price)[0]||null}
export function silent(a,now=Date.now()){if(!a.qon||!a.quiet)return false;const [x,y]=a.quiet.split('-').map(Number),h=new Date(now+4*3600000).getUTCHours();return x!==y&&(x<y?h>=x&&h<y:h>=x||h<y)}
async function page(tradeType,page){
 const r=await fetch('https://p2p.binance.com/bapi/c2c/v2/friendly/c2c/adv/search',{method:'POST',headers:{'content-type':'application/json','user-agent':'Mozilla/5.0'},body:JSON.stringify({fiat:'AMD',asset:'USDT',tradeType,page,rows:20,payTypes:[],countries:[],publisherType:null,proMerchantAds:false,shieldMerchantAds:false}),signal:AbortSignal.timeout(9000)});
 if(!r.ok)throw Error('rates_unavailable');const j=await r.json();if(!Array.isArray(j.data)||(!j.data.length&&page===1))throw Error('rates_unavailable');
 return j.data.map(x=>({price:Number(x.adv?.price),min:Number(x.adv?.minSingleTransAmount),max:Number(x.adv?.maxSingleTransAmount),qty:Number(x.adv?.tradableQuantity),pay:(x.adv?.tradeMethods||[]).map(m=>String(m.tradeMethodName||m.identifier||'')).filter(Boolean),name:String(x.advertiser?.nickName||''),rate:x.advertiser?.monthFinishRate??null,orders:x.advertiser?.monthOrderCount??null})).filter(x=>Number.isFinite(x.price)&&x.price>0&&Number.isFinite(x.min)&&Number.isFinite(x.max));
}
let cache=null,inflight=null;
export async function rates(env){
 if(cache&&Date.now()-cache.updated<60000)return cache;
 if(inflight)return inflight;
 inflight=(async()=>{
  const saved=await env.DB.get(RATES,'json');if(saved&&Date.now()-saved.updated<60000)return cache=saved;
  // Require all requested pages; an incomplete feed must not trigger a recovery message.
  const [b1,b2,b3,s]=await Promise.all([page('BUY',1),page('BUY',2),page('BUY',3),page('SELL',1)]);
  const buy=[...b1,...b2,...b3].sort((a,b)=>a.price-b.price),sell=s.sort((a,b)=>b.price-a.price);if(!buy.length||!sell.length)throw Error('rates_unavailable');
  const data={updated:Date.now(),buy,sell};await env.DB.put(RATES,JSON.stringify(data));cache=data;
  try{let h=await env.DB.get(HIST,'json')||{pts:[]};const t=Math.floor(data.updated/1000);h.pts=(h.pts||[]).filter(x=>t-x[0]<7*86400);h.pts.push([t,buy[0].price,sell[0].price]);await env.DB.put(HIST,JSON.stringify(h))}catch{console.warn('P2P history save failed')}
  return data;
 })();try{return await inflight}finally{inflight=null}
}
export async function history(env){return await env.DB.get(HIST,'json')||{pts:[]}}
export async function signals(env){return await env.DB.get(KEY,'json')||{}}
export async function saveSignals(env,s){await env.DB.put(KEY,JSON.stringify(s))}
export async function removeSignal(env,uid){const s=await signals(env);if(Object.hasOwn(s,uid)){delete s[uid];await saveSignals(env,s)}}
export async function testSignal(env,a,chat,call){const d=await rates(env),best=pickBest(d.buy,a);const quiet=silent(a),hit=!!(best&&a.price>0&&best.price<=a.price);const verdict=!best?'Нет подходящих объявлений':!a.price?'Порог не задан':hit?'Сигнал сработал бы сейчас':'Цена выше порога';const r=await call('sendMessage',{chat_id:chat,disable_notification:quiet,text:'🧪 Тест сигнала USDT/AMD\n'+(best?'Лучшая цена: '+fmt(best.price)+' AMD\n':'')+'Порог: '+(a.price?fmt(a.price)+' AMD':'не задан')+'\n'+verdict+'\n'+(quiet?'🔕 Без звука':'Со звуком')});return {best,hit,quiet,sent:!!r.ok,updated:d.updated,verdict}}
export async function tick(env,call){
 const tg=await env.DB.get('telegram:v2','json');if(!env.TELEGRAM_BOT_TOKEN?.trim()||!tg?.enabled||!tg.bot)return {checked:0,sent:0};
 const db=await env.DB.get('db','json')||{users:[]},active=new Set(['admin',...db.users.filter(u=>!u.blocked).map(u=>u.id)]),s=await signals(env);let checked=0,sent=0,failed=0;
 // Refresh market even when nobody has configured an alert.
 const data=await rates(env),now=Date.now();
 for(const [uid,a] of Object.entries(s)){
  const link=tg.links?.[uid];if(!active.has(uid)||!link||a.chat!==link.chat||a.bot!==tg.bot)continue;
  checked++;const ad=pickBest(data.buy,a),best=ad?.price??Infinity,last=a.last||0,rem=a.rem||0,elapsed=(now-(a.ts||0))/60000;let text='',next;
  if(best<=a.price){const fresh=!last||best<last,remind=!fresh&&a.ts&&rem<3&&elapsed>=(rem===0?10:30);if(fresh||remind){text=(fresh?'📉 USDT/AMD: '+(last?'цена стала ниже: ':'достигнут порог: '):'⏰ USDT/AMD: выгодная цена сохраняется: ')+fmt(best)+' AMD\nПродавец: '+(ad.name||'—')+'\nЛимит: '+fmt(ad.min)+' – '+fmt(ad.max)+' AMD\nБанки: '+ad.pay.join(', ')+'\nВаш порог: '+fmt(a.price)+' AMD'+(a.amount?'\nВаша сумма: '+fmt(a.amount)+' AMD':'');next={last:fresh?best:last,ts:now,rem:fresh?0:rem+1}}}
  else if(last){text='📈 USDT/AMD: подходящая цена больше не ниже порога '+fmt(a.price)+' AMD. '+(Number.isFinite(best)?'Сейчас '+fmt(best)+' AMD.':'Подходящих объявлений нет.');next={last:0,ts:0,rem:0}}
  if(!text)continue;const r=await call('sendMessage',{chat_id:link.chat,text:text.slice(0,4000),disable_notification:silent(a,now)});if(r.ok){Object.assign(a,next);await saveSignals(env,s);sent++;try{await addNotice(env,uid,'p2p','Сигнал Binance P2P',text,{quiet:silent(a,now)})}catch{}}else failed++;
 }
 return {checked,sent,failed,updated:data.updated};
}
export function telegramCall(token){return async(method,body={})=>{try{const r=await fetch('https://api.telegram.org/bot'+token+'/'+method,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(7000)});return await r.json()}catch{return {ok:false}}}}
