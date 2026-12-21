import {securityRoutes,stateFor,versionFor,liveSession,createSession,beginLogin} from './security.mjs';
import {monitor} from './monitor.mjs';
import {notificationRoutes,addNotice} from './notifications.mjs';
import {reportRoutes} from './reports.mjs';
import {walletRoutes} from './wallet.mjs';
import {backupRoute} from './backup.mjs';
import {googleRoutes} from './google.mjs';
import {telegramRoutes,telegramAccountNotice} from './telegram.mjs';
/* Monera: сервер пользователей и курса (Cloudflare Worker + KV)
   Нужно: KV-привязка с именем DB, секреты APP_SECRET и ADMIN_PASSWORD.
   Необязательно: переменная ALLOWED_ORIGIN (например, https://имя.github.io). */

const enc = new TextEncoder();
const HEX = u => [...u].map(b => b.toString(16).padStart(2, '0')).join('');
const B64 = u => btoa(String.fromCharCode(...u)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const UNB64 = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const norm = p => String(p == null ? '' : p).trim().toLowerCase();

const cors = env => ({
  'access-control-allow-origin': env.ALLOWED_ORIGIN || '*',
  'access-control-allow-headers': 'authorization,content-type',
  'access-control-allow-methods': 'GET,POST,PUT,DELETE,OPTIONS',
  'access-control-max-age': '86400',
  'vary': 'origin'
});
const json = (env, obj, status = 200) => new Response(JSON.stringify(obj), {
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...cors(env) }
});

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(data)));
}
const sha256hex = async s => HEX(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s))));
const safeEq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };

const pwKey = async (env, pw) => HEX(await hmac(env.APP_SECRET, 'pw:' + norm(pw)));   // проверочное значение пароля
const legacyKey = pw => sha256hex('monera|' + norm(pw));                              // для переноса старого списка

async function signToken(env, role, sub, ttlMs, version=0, sid) {
  const payload = B64(enc.encode(JSON.stringify({ r: role, s: sub, v: version, sid, e: Date.now() + ttlMs })));
  const sig = B64(await hmac(env.APP_SECRET, 'tok:' + payload));
  return payload + '.' + sig;
}
async function readToken(env, request, diagnose=false) {
  const h = request.headers.get('authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : '';
  const [payload, sig] = t.split('.');
  if (!payload || !sig) return null;
  const good = B64(await hmac(env.APP_SECRET, 'tok:' + payload));
  if (!safeEq(good, sig)) return null;
  try {
    const d = JSON.parse(new TextDecoder().decode(UNB64(payload)));
    if (!d || d.e <= Date.now()) return null;
    if (!['a','u'].includes(d.r)) return null;
    const db = await getDb(env);
    if (d.s === 'admin') return d.r==='a' && d.v===versionFor(env,db,'admin') && liveSession(db.rootSecurity,d.sid,d.v)?d:null;
    const u = db.users.find(u => u.id === d.s);
    if (diagnose && u?.blocked) return {...d, denied:u.pending?'pending':'blocked'};
    if (!u || u.blocked || (u.sessionVersion||0)!==(d.v||0) || (d.r==='a'&&!u.admin) || !liveSession(u.security,d.sid,d.v||0)) return null;
    if (Date.now()-(u.lastSeen||0)>300000) { u.lastSeen=Date.now(); await saveDb(env,db); }
    return d;
  } catch (e) { return null; }
}

async function getDb(env) {
  const d = await env.DB.get('db', 'json');
  return d && Array.isArray(d.users) ? d : { users: [] };
}
const saveDb = (env, db) => env.DB.put('db', JSON.stringify(db));
const pub = u => ({ id: u.id, first: u.first, last: u.last, pct: u.pct == null ? '' : String(u.pct), canPct: u.canPct !== false });
const newId = () => 'u' + crypto.randomUUID().replaceAll('-','');
const adminPub = u => ({...pub(u), admin:!!u.admin, blocked:!!u.blocked, pending:!!u.pending, googleEmail:u.googleEmail||'', googleLinked:!!u.googleSub, hasPassword:!!(u.pk||u.lh), lastLogin:u.lastLogin||0, lastSeen:u.lastSeen||0});
function audit(db, actor, action, target) { db.audit=[{ts:Date.now(),actor,action,target},...(db.audit||[])].slice(0,200); }
function revoke(u){u.sessionVersion=(u.sessionVersion||0)+1;if(u.security)u.security.sessions=[];}
async function issueLogin(env,db,uid,request,method){
 const u=uid==='admin'?null:db.users.find(x=>x.id===uid);
 const sid=createSession(env,db,uid,request,method),v=versionFor(env,db,uid);
 if(u)u.lastLogin=u.lastSeen=Date.now();
 await saveDb(env,db);
 try{await addNotice(env,uid,'security','Безопасность аккаунта','Новый вход: '+(method==='google'?'Google':'пароль')+'. Проверьте список устройств в настройках безопасности.')}catch{}
 if(uid==='admin')return {role:'admin',token:await signToken(env,'a',uid,2*3600e3,v,sid)};
 const userToken=await signToken(env,'u',uid,30*86400e3,v,sid);
 return u.admin?{role:'admin',token:await signToken(env,'a',uid,2*3600e3,v,sid),userToken,user:pub(u)}:{role:'user',token:userToken,user:pub(u)};
}
async function userLogin(env,db,u,request,method='google'){
 return (await beginLogin(env,db,u.id,method))||await issueLogin(env,db,u.id,request,method);
}

async function rlGet(env, ip) { try { return await env.DB.get('rl:' + ip, 'json'); } catch (e) { return null; } }
async function rlFail(env, ip, st) {
  try {
    const n = ((st && st.n) || 0) + 1;
    await env.DB.put('rl:' + ip, JSON.stringify({ n }), { expirationTtl: n >= 5 ? 300 : 60 });
  } catch (e) {}
}

function cleanPct(v) {
  if (v === '' || v == null) return '';
  const n = Number(String(v).replace(',', '.'));
  return isFinite(n) && n >= 0 && n <= 100 ? String(n) : null;
}

async function login(env, request) {
  const ip = request.headers.get('CF-Connecting-IP') || 'x';
  const st = await rlGet(env, ip);
  if (st && st.n >= 5) return json(env, { error: 'locked' }, 429);
  let body; try { body = await request.json(); } catch (e) { return json(env, { error: 'bad_request' }, 400); }
  const pw = body && body.password;
  if (typeof pw !== 'string' || !pw.trim() || pw.length > 100) return json(env, { error: 'bad_request' }, 400);

  const [a, b] = await Promise.all([sha256hex(norm(pw)), sha256hex(norm(env.ADMIN_PASSWORD || '\u0000none'))]);
  if (env.ADMIN_PASSWORD && safeEq(a, b)) {
    if (st) { try { await env.DB.delete('rl:' + ip); } catch (e) {} }
    const db=await getDb(env);return json(env,(await beginLogin(env,db,'admin','password'))||await issueLogin(env,db,'admin',request,'password'));
  }
  const db = await getDb(env), pk = await pwKey(env, pw);
  let u = db.users.find(x => x.pk && safeEq(x.pk, pk));
  if (!u) {
    const lh = await legacyKey(pw);
    u = db.users.find(x => x.lh && safeEq(x.lh, lh));
    if (u) { u.pk = pk; delete u.lh; try { await saveDb(env, db); } catch (e) {} }
  }
  if (u?.blocked) return json(env,{error:u.pending?'pending':'blocked'},403);
  if (!u) { await rlFail(env, ip, st); return json(env, { error: 'bad_password' }, 401); }
  if (st) { try { await env.DB.delete('rl:' + ip); } catch (e) {} }
  return json(env, await userLogin(env,db,u,request,'password'));
}


const BANK_KEY='banks:global:v1';
function cleanBanks(b){
 if(!b||!Array.isArray(b.ru)||!Array.isArray(b.am))return null;
 const out={};
 for(const k of ['ru','am']){const arr=b[k];if(arr.length>200||arr.some(x=>typeof x!=='string'||!x.trim()||x.length>60))return null;out[k]=arr.map(x=>x.trim());if(new Set(out[k].map(x=>x.toLowerCase())).size!==arr.length)return null;const off=b.disabled?.[k]||[];if(!Array.isArray(off)||off.some(x=>!out[k].includes(x)))return null;(out.disabled??={})[k]=[...new Set(off)];}return out;
}
function rangeOf(url){const start=Number(url.searchParams.get('from')||0),end=Number(url.searchParams.get('to')||8640000000000000);return Number.isSafeInteger(start)&&Number.isSafeInteger(end)&&start>=0&&end>start&&end<=8640000000000000?{start,end}:null;}
function summarize(history,range){let count=0,profit=0,rub=0,usd=0,best=null,worst=null,positive=0,negative=0,unknown=0;for(const x of history||[]){if(!Number.isFinite(x.ts)||x.ts<range.start||x.ts>=range.end||!Number.isFinite(x.profit))continue;count++;profit+=x.profit;if(Number.isFinite(x.rub)&&x.rub>0)rub+=x.rub;else {const m=/·\s*([\d\s.,]+?)\s*₽/.exec(x.title||'');rub+=m?Number(m[1].replace(/\s/g,'').replace(',','.'))||0:0;}if(Number.isFinite(x.usdPlat)&&x.usdPlat>0)usd+=x.usdPlat;else unknown++;best=best===null?x.profit:Math.max(best,x.profit);worst=worst===null?x.profit:Math.min(worst,x.profit);if(x.profit>0.005)positive++;if(x.profit<-0.005)negative++;}return {count,profit,rub,usd,roi:usd>0&&!unknown?profit/usd*100:null,best,worst,positive,negative,unknown};}

async function admin(env, request, url, ctx) {
  const tk = await readToken(env, request);
  if (!tk || tk.r !== 'a') return json(env, { error: 'unauthorized' }, 401);
  const db = await getDb(env);
  const list = () => ({ users: db.users.map(adminPub), root:tk.s==='admin', actor:tk.s });
  const path = url.pathname;
  if (path.startsWith('/admin/backup/')) { if(tk.s!=='admin') return json(env,{error:'forbidden'},403); return backupRoute(env,request,path,json); }

  if (path.startsWith('/admin/messages')) { const r = await adminMessages(env, request, ctx, url, db); if (r) return r; }

  if(path==='/admin/banks'&&request.method==='PUT'){
    const b=await request.json(), clean=cleanBanks(b);if(!clean)return json(env,{error:'bad_banks'},400);
    const old=await env.DB.get(BANK_KEY,'json');if(b.revision!==(old?.revision||0))return json(env,{error:'conflict'},409);
    const next={...clean,revision:(old?.revision||0)+1,updatedAt:Date.now()};await env.DB.put(BANK_KEY,JSON.stringify(next));return json(env,next);
  }
  if(path==='/admin/analytics'&&request.method==='GET'){
    if(tk.s!=='admin')return json(env,{error:'forbidden'},403);
    const range=rangeOf(url);if(!range)return json(env,{error:'bad_range'},400);
    const offset=Number(url.searchParams.get('offset')||0);if(!Number.isSafeInteger(offset)||offset<0)return json(env,{error:'bad_range'},400);
    const users=db.users.slice(offset,offset+20);const rows=[];
    for(let i=0;i<users.length;i+=5){rows.push(...await Promise.all(users.slice(i,i+5).map(async u=>{const st=await env.DB.get('sync:'+u.id,'json');return {id:u.id,name:u.first+' '+u.last,blocked:!!u.blocked,lastSeen:u.lastSeen||0,limited:(st?.history?.length||0)>=200,...summarize(st?.history,range)};})));}
    return json(env,{rows,next:offset+20<db.users.length?offset+20:null});
  }
  if (path === '/admin/users' && request.method === 'GET') return json(env, list());
  if (path === '/admin/audit' && request.method === 'GET') return json(env,{events:db.audit||[]});
  if (path === '/admin/account' && request.method === 'POST') {
    const b=await request.json(), u=db.users.find(x=>x.id===b.id);
    if(!u) return json(env,{error:'not_found'},404);
    if(u.id===tk.s || (tk.s!=='admin'&&(u.admin||b.action==='grant'||b.action==='revoke_admin'))) return json(env,{error:'forbidden'},403);
    switch(b.action){
      case 'block': u.blocked=true; revoke(u); break;
      case 'unblock': u.blocked=false;u.pending=false;revoke(u);break;
      case 'grant': if(u.blocked) return json(env,{error:'blocked'},400);u.admin=true;revoke(u);break;
      case 'revoke_admin': u.admin=false;revoke(u);break;
      case 'logout': revoke(u);break;
      case 'unlink_google': if(!u.pk&&!u.lh)return json(env,{error:'password_required'},400);delete u.googleSub;delete u.googleEmail;revoke(u);break;
      default:return json(env,{error:'bad_request'},400);
    }
    audit(db,tk.s,b.action,u.id);await saveDb(env,db);try{const labels={block:'Аккаунт заблокирован.',unblock:'Аккаунт разблокирован.',grant:'Предоставлены права администратора.',revoke_admin:'Права администратора отозваны.',logout:'Ваши сессии завершены.',unlink_google:'Google отвязан от аккаунта.'};if(labels[b.action])await addNotice(env,u.id,'security','Статус аккаунта',labels[b.action])}catch{}try{await telegramAccountNotice(env,u.id,b.action)}catch{}return json(env,list());
  }

  if (path === '/admin/users' && request.method === 'PUT') {
    let b; try { b = await request.json(); } catch (e) { return json(env, { error: 'bad_request' }, 400); }
    const first = String(b.first || '').trim().slice(0, 40), last = String(b.last || '').trim().slice(0, 40);
    if (!first || !last) return json(env, { error: 'names_required' }, 400);
    const pct = cleanPct(b.pct); if (pct === null) return json(env, { error: 'bad_pct' }, 400);
    const canPct = b.canPct !== false;
    const ex = b.id ? db.users.find(x => x.id === b.id) : null;
    if (b.id && !ex) return json(env, { error: 'not_found' }, 404);
    if(ex && tk.s!=='admin' && ex.admin) return json(env,{error:'forbidden'},403);
    let pk = ex ? ex.pk : undefined, lh = ex ? ex.lh : undefined;
    const pw = typeof b.password === 'string' ? b.password : '';
    if (pw.trim() !== '' || !ex) {
      if (pw.trim().length < 8 || pw.length > 100) return json(env, { error: 'short_password' }, 400);
      const npk = await pwKey(env, pw), nlh = await legacyKey(pw);
      const adm = env.ADMIN_PASSWORD && norm(pw) === norm(env.ADMIN_PASSWORD);
      const dup = db.users.some(x => x !== ex && ((x.pk && safeEq(x.pk, npk)) || (x.lh && safeEq(x.lh, nlh))));
      if (adm || dup) return json(env, { error: 'dup_password' }, 409);
      pk = npk; lh = undefined;
    }
    if (ex) { Object.assign(ex, { first, last, pct, canPct, pk, lh }); if(pw.trim())revoke(ex); audit(db,tk.s,'edit',ex.id); }
    else { const id=newId();db.users.push({ id, first, last, pct, canPct, pk });audit(db,tk.s,'create',id); }
    db.users.forEach(x => { if (x.lh === undefined) delete x.lh; });
    await saveDb(env, db);
    return json(env, list());
  }

  const m = path.match(/^\/admin\/users\/([\w-]+)$/);
  if (m && request.method === 'DELETE') {
    const u=db.users.find(x=>x.id===m[1]);
    if(!u)return json(env,{error:'not_found'},404);
    if(u.id===tk.s||(tk.s!=='admin'&&u.admin))return json(env,{error:'forbidden'},403);
    db.users = db.users.filter(x => x.id !== m[1]);audit(db,tk.s,'delete',m[1]);
    await saveDb(env, db);
    return json(env, list());
  }

  if (path === '/admin/import' && request.method === 'POST') {
    let b; try { b = await request.json(); } catch (e) { return json(env, { error: 'bad_request' }, 400); }
    let added = 0;
    for (const u of Array.isArray(b.users) ? b.users : []) {
      if (!u || String(u.id)==='admin' || !/^[0-9a-f]{64}$/.test(String(u.lh)) || !u.first || !u.last) continue;
      if (db.users.some(x => x.id === u.id || (x.lh && x.lh === u.lh))) continue;
      const pct = cleanPct(u.pct);
      db.users.push({ id: String(u.id || newId()).slice(0, 40), first: String(u.first).slice(0, 40), last: String(u.last).slice(0, 40), pct: pct === null ? '' : pct, canPct: u.canPct !== false, lh: u.lh });
      added++;
    }
    if (added) {audit(db,tk.s,'import',String(added));await saveDb(env, db);}
    return json(env, { ...list(), added });
  }
  return json(env, { error: 'not_found' }, 404);
}


/* ---------- сообщения (хранятся 7 дней) ---------- */
const KEEP = 7 * 86400e3;
async function getMsgs(env) {
  const d = await env.DB.get('msgs', 'json');
  const now = Date.now();
  return { list: (d && Array.isArray(d.list) ? d.list : []).filter(m => m.ts > now - KEEP), adminSeen: (d && d.adminSeen) || 0 };
}
const saveMsgs = (env, m) => env.DB.put('msgs', JSON.stringify(m));
const cleanText = t => String(t == null ? '' : t).replace(/\r/g, '').trim();
const fullName = u => u.first + ' ' + u.last;
const snip = t => t.length > 140 ? t.slice(0, 137) + '…' : t;

/* ---------- уведомления (Web Push, VAPID) ---------- */
const PUSH_HOST = /(^|\.)(googleapis\.com|push\.services\.mozilla\.com|push\.apple\.com|notify\.windows\.com)$/;
async function getSubs(env) { const d = await env.DB.get('subs', 'json'); return d && Array.isArray(d.list) ? d.list : []; }
const saveSubs = (env, list) => env.DB.put('subs', JSON.stringify({ list }));

async function getVapid(env) {
  const v = await env.DB.get('vapid', 'json');
  if (v && v.priv && v.pub) return v;
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const nv = {
    priv: await crypto.subtle.exportKey('jwk', kp.privateKey),
    pub: B64(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)))
  };
  await env.DB.put('vapid', JSON.stringify(nv));
  return nv;
}
async function vapidAuth(env, aud) {
  const v = await getVapid(env);
  const key = await crypto.subtle.importKey('jwk', v.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const h = B64(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const p = B64(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT || 'mailto:admin@example.com' })));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(h + '.' + p)));
  return 'vapid t=' + h + '.' + p + '.' + B64(sig) + ', k=' + v.pub;
}
async function setPending(env, entries) {
  const d = (await env.DB.get('pend', 'json')) || {}, now = Date.now();
  for (const k of Object.keys(d)) if (d[k].e < now) delete d[k];
  for (const x of entries) d[x.h] = { t: x.title, b: x.body, e: now + 10 * 60e3 };
  await env.DB.put('pend', JSON.stringify(d));
}
async function notify(env, subs, title, body) {
  if (!subs.length) return;
  try { await setPending(env, await Promise.all(subs.map(async s => ({ h: await sha256hex(s.ep), title, body })))); } catch (e) {}
  const dead = [];
  await Promise.all(subs.map(async s => {
    try {
      const auth = await vapidAuth(env, new URL(s.ep).origin);
      const r = await fetch(s.ep, { method: 'POST', headers: { authorization: auth, ttl: '3600', urgency: 'high' }, body: '' });
      if (r.status === 404 || r.status === 410) dead.push(s.ep);
    } catch (e) {}
  }));
  if (dead.length) { try { await saveSubs(env, (await getSubs(env)).filter(x => !dead.includes(x.ep))); } catch (e) {} }
}
const later = (ctx, p) => ctx && ctx.waitUntil ? (ctx.waitUntil(p), Promise.resolve()) : p;

const userView = (m, uid) => ({ id: m.id, ts: m.ts, text: m.text, dir: m.from === uid ? 'out' : 'in', all: m.to === 'all' });
const adminView = (m, users) => {
  const by = id => { const u = users.find(x => x.id === id); return u ? fullName(u) : null; };
  return {
    id: m.id, ts: m.ts, text: m.text,
    dir: m.from === 'admin' ? 'out' : 'in',
    fromName: m.from === 'admin' ? 'Админ' : (by(m.from) || m.fromName || 'Пользователь'),
    toName: m.to === 'all' ? 'Все' : m.to === 'admin' ? 'Админ' : (by(m.to) || 'Пользователь'),
    to: m.to, from: m.from
  };
};

async function userMessages(env, request, ctx, url, tk) {
  const db = await getDb(env), me = db.users.find(x => x.id === tk.s);
  if (!me) return json(env, { error: 'unauthorized' }, 401);
  const m = await getMsgs(env);
  const mine = m.list.filter(x => x.from === me.id || (x.from === 'admin' && (x.to === 'all' || x.to === me.id)));
  const view = () => {
    const unread = mine.filter(x => x.from === 'admin' && x.ts > (me.seen || 0)).length;
    return { messages: mine.map(x => userView(x, me.id)), unread, seen: me.seen || 0 };
  };
  if (request.method === 'GET') return json(env, view());
  if (url.pathname === '/messages/seen' && request.method === 'POST') {
    if (mine.some(x => x.from === 'admin' && x.ts > (me.seen || 0))) { me.seen = Date.now(); await saveDb(env, db); }
    return json(env, { ...view(), unread: 0 });
  }
  if (request.method === 'POST') {
    let b; try { b = await request.json(); } catch (e) { return json(env, { error: 'bad_request' }, 400 ); }
    const text = cleanText(b.text);
    if (!text) return json(env, { error: 'empty' }, 400);
    if (text.length > 1000) return json(env, { error: 'too_long' }, 400);
    const last = mine.filter(x => x.from === me.id).pop();
    if (last && Date.now() - last.ts < 2000) return json(env, { error: 'too_fast' }, 429);
    m.list.push({ id: newId(), ts: Date.now(), from: me.id, fromName: fullName(me), to: 'admin', text });
    await saveMsgs(env, m);
    const subs = (await getSubs(env)).filter(x => x.who === 'admin');
    await later(ctx, notify(env, subs, 'Сообщение от ' + fullName(me), snip(text)));
    mine.push(m.list[m.list.length - 1]);
    return json(env, view());
  }
  return json(env, { error: 'not_found' }, 404);
}

async function adminMessages(env, request, ctx, url, db) {
  const m = await getMsgs(env);
  const view = () => ({
    messages: m.list.map(x => adminView(x, db.users)),
    unread: m.list.filter(x => x.to === 'admin' && x.ts > m.adminSeen).length,
    seen: m.adminSeen
  });
  const path = url.pathname;
  if (path === '/admin/messages' && request.method === 'GET') return json(env, view());
  if (path === '/admin/messages/seen' && request.method === 'POST') {
    if (m.list.some(x => x.to === 'admin' && x.ts > m.adminSeen)) { m.adminSeen = Date.now(); await saveMsgs(env, m); }
    return json(env, { ...view(), unread: 0 });
  }
  if (path === '/admin/messages' && request.method === 'POST') {
    let b; try { b = await request.json(); } catch (e) { return json(env, { error: 'bad_request' }, 400); }
    const text = cleanText(b.text);
    if (!text) return json(env, { error: 'empty' }, 400);
    if (text.length > 1000) return json(env, { error: 'too_long' }, 400);
    const to = String(b.to || '');
    if (to !== 'all' && !db.users.some(x => x.id === to)) return json(env, { error: 'bad_recipient' }, 400);
    m.list.push({ id: newId(), ts: Date.now(), from: 'admin', to, text });
    await saveMsgs(env, m);
    const subs = (await getSubs(env)).filter(x => to === 'all' ? x.who !== 'admin' : x.who === to);
    await later(ctx, notify(env, subs, 'Monera: сообщение от админа', snip(text)));
    return json(env, { ...view(), delivered: subs.length });
  }
  const del = path.match(/^\/admin\/messages\/([\w-]+)$/);
  if (del && request.method === 'DELETE') {
    m.list = m.list.filter(x => x.id !== del[1]);
    await saveMsgs(env, m);
    return json(env, view());
  }
  return null;
}

async function pushRoutes(env, request, url) {
  const p = url.pathname;
  if (p === '/push/key' && request.method === 'GET') return json(env, { key: (await getVapid(env)).pub });
  if (p === '/push/peek' && request.method === 'GET') {
    const h = url.searchParams.get('e') || '';
    const d = (await env.DB.get('pend', 'json')) || {};
    const x = /^[0-9a-f]{64}$/.test(h) ? d[h] : null;
    return json(env, x && x.e > Date.now() ? { title: x.t, body: x.b } : {});
  }
  if (p === '/push/subscribe' || p === '/push/unsubscribe') {
    const tk = await readToken(env, request);
    if (!tk) return json(env, { error: 'unauthorized' }, 401);
    let b; try { b = await request.json(); } catch (e) { return json(env, { error: 'bad_request' }, 400); }
    const ep = String((b && (b.endpoint || (b.subscription && b.subscription.endpoint))) || '');
    let host = ''; try { const u = new URL(ep); if (u.protocol === 'https:') host = u.hostname; } catch (e) {}
    if (!host || !PUSH_HOST.test(host) || ep.length > 1000) return json(env, { error: 'bad_endpoint' }, 400);
    let list = (await getSubs(env)).filter(x => x.ep !== ep);
    if (p === '/push/subscribe') list.push({ ep, who: tk.s, ts: Date.now() });
    await saveSubs(env, list.slice(-500));
    return json(env, { ok: true });
  }
  return null;
}

let lastRateSave=0;
async function rate(env) {
  const tries = [
    async () => {
      const j = await (await fetch('https://api.rapira.net/open/market/rates', { cf: { cacheTtl: 5, cacheEverything: true } })).json();
      return Number((j.data || []).find(x => x.symbol === 'USDT/RUB').close);
    },
    async () => {
      const j = await (await fetch('https://satoshkin.com/api/public/rates/v1/usdt-rub', { cf: { cacheTtl: 5, cacheEverything: true } })).json();
      return Number(j.sources.find(x => String(x.venue).toLowerCase() === 'rapira').midpoint);
    }
  ];
  for (const t of tries) {
    try { const p = await t(); if (isFinite(p) && p > 1 && p < 1000) {const ts=Date.now();if(ts-lastRateSave>60000){lastRateSave=ts;try{await env.DB.put('notice:rapira',JSON.stringify({close:p,ts}),{expirationTtl:86400})}catch{}}return json(env,{symbol:'USDT/RUB',close:p,ts});} } catch (e) {}
  }
  return json(env, { error: 'unavailable' }, 502);
}

const syncSettings=new Set(['monera_banks','monera_rt_mode','monera_manual','monera_animals','monera_hide_sums','pref']);
async function syncUser(env,request){
 const tk=await readToken(env,request,true);
 if(tk?.denied)return json(env,{error:tk.denied},403);
 if(!tk||(tk.r!=='u'&&!(tk.r==='a'&&tk.s==='admin')))return json(env,{error:'unauthorized'},401);
 const key='sync:'+tk.s;
 const state=await env.DB.get(key,'json')||{history:[],settings:{},revision:0};
 if(request.method==='GET')return json(env,state);
 let b;try{b=await request.json()}catch{return json(env,{error:'bad_request'},400)}
 if(!b||!Array.isArray(b.changes)||b.changes.length>600||!b.settings||typeof b.settings!=='object'||Array.isArray(b.settings))return json(env,{error:'bad_request'},400);
 const map=new Map(state.history.map(x=>[x.id,x]));
 const allowed=new Set(['id','ts','sig','from','to','who','title','profit','pct','rub','usdPlat','text','note','tg']);
 for(const c of b.changes){
  if(!c||typeof c.id!=='string'||!(/^[a-zA-Z0-9_-]{1,80}$/).test(c.id))return json(env,{error:'bad_record'},400);
  if(c.remove===true){map.delete(c.id);continue;}
  if(!c.patch||typeof c.patch!=='object'||Array.isArray(c.patch))return json(env,{error:'bad_record'},400);
  const old=map.get(c.id);if(!old&&!c.create)continue;
  const x={...(old||{}),id:c.id};
  for(const [k,v] of Object.entries(c.patch)){
   if(!allowed.has(k)||k==='id'||!['string','number','boolean'].includes(typeof v)&&v!==null||typeof v==='string'&&v.length>16000)return json(env,{error:'bad_record'},400);
   if(v===null)delete x[k];else x[k]=v;
  }
  if(!Number.isFinite(x.ts)||Math.abs(x.ts)>8.64e15||typeof x.title!=='string'||typeof x.text!=='string'||!Number.isFinite(x.profit)||!Number.isFinite(x.pct))return json(env,{error:'bad_record'},400);
  map.set(c.id,x);
 }
 for(const [k,v] of Object.entries(b.settings)){
  if(!syncSettings.has(k)||v!==null&&(typeof v!=='string'||v.length>4000))return json(env,{error:'bad_settings'},400);
  state.settings[k]=v;
 }
 state.history=[...map.values()].sort((a,b)=>b.ts-a.ts).slice(0,200);state.revision=(state.revision||0)+1;
 if(JSON.stringify(state).length>850000)return json(env,{error:'sync_too_large'},413);
 await env.DB.put(key,JSON.stringify(state));return json(env,state);
}
const notifications=notificationRoutes({json,readToken,getDb});
const reports=reportRoutes({json,readToken,getDb});
const wallet=walletRoutes({json,readToken});
const telegram=telegramRoutes({json,readToken,getDb});
const google=googleRoutes({json,readToken,getDb,saveDb,newId,userLogin,audit,revoke});
const security=securityRoutes({json,readToken,getDb,saveDb,issueLogin});
export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(env) });
    if (!env.DB || !env.APP_SECRET) return json(env, { error: 'not_configured' }, 500);
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith('/security/')) return await security(env,request,url);
      if (url.pathname.startsWith('/auth/google/')) return await google(env,request,url);
      if (url.pathname.startsWith('/telegram/')) return await telegram(env,request,url);
      if (url.pathname === '/login' && request.method === 'POST') return await login(env, request);
      if (url.pathname === '/me/notifications' && ['GET','POST'].includes(request.method)) return await notifications(env,request);
      if (url.pathname === '/me/reports' && request.method === 'GET') return await reports(env,request,url);
      if (url.pathname === '/me/wallet' && ['GET','POST'].includes(request.method)) return await wallet(env,request);
      if (url.pathname === '/sync' && ['GET','POST'].includes(request.method)) return await syncUser(env,request);
      if (url.pathname === '/me/banks' && request.method === 'GET') { const tk=await readToken(env,request);if(!tk)return json(env,{error:'unauthorized'},401);return json(env,{banks:await env.DB.get(BANK_KEY,'json')}); }
      if (url.pathname === '/me' && request.method === 'GET') {
        const tk = await readToken(env, request,true);
        if(tk?.denied) return json(env,{error:tk.denied},403);
        if (!tk || tk.r !== 'u') return json(env, { error: 'unauthorized' }, 401);
        const u = (await getDb(env)).users.find(x => x.id === tk.s);
        return u ? json(env, { user: pub(u), googleLinked:!!u.googleSub }) : json(env, { error: 'unauthorized' }, 401);
      }
      if (url.pathname === '/rate' && request.method === 'GET') return await rate(env);
      if (url.pathname.startsWith('/push/')) { const r = await pushRoutes(env, request, url); if (r) return r; }
      if (url.pathname === '/messages' || url.pathname === '/messages/seen') {
        const tk = await readToken(env, request);
        if (!tk || tk.r !== 'u') return json(env, { error: 'unauthorized' }, 401);
        return await userMessages(env, request, ctx, url, tk);
      }
      if (url.pathname === '/admin/monitor' && request.method === 'GET') { const tk=await readToken(env,request); if(!tk||tk.r!=='a')return json(env,{error:'unauthorized'},401); if(tk.s!=='admin')return json(env,{error:'forbidden'},403); return json(env,await monitor(env)); }
      if (url.pathname.startsWith('/admin/')) return await admin(env, request, url, ctx);
      return json(env, { error: 'not_found' }, 404);
    } catch (e) {
      return json(env, { error: 'server_error' }, 500);
    }
  }
};
