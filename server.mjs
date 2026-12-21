import {recordJob} from './monitor.mjs';
import {makeBackup} from './backup.mjs';
import {timingSafeEqual} from 'node:crypto';
import {rates,history,tick,telegramCall} from './p2p.mjs';
import http from 'node:http';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import api from './monera-api.mjs';
const root=fileURLToPath(new URL('.',import.meta.url));
const env={...process.env};
const configured=!!(env.SUPABASE_URL && env.SUPABASE_SERVICE_ROLE_KEY && env.APP_SECRET?.length>=32 && env.ADMIN_PASSWORD?.length>=8);
const headers={apikey:env.SUPABASE_SERVICE_ROLE_KEY,Authorization:'Bearer '+env.SUPABASE_SERVICE_ROLE_KEY,'Content-Type':'application/json'};
async function rest(method,query='',body){
 const r=await fetch(env.SUPABASE_URL.replace(/\/$/,'')+'/rest/v1/monera_kv'+query,{method,headers:{...headers,...(method==='POST'?{Prefer:'resolution=merge-duplicates,return=minimal'}:{})},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(12000)});
 if(!r.ok)throw Error('database HTTP '+r.status); return r.status===204||method!=='GET'?null:r.json();
}
env.DB={async get(key,type){const q=new URLSearchParams({key:'eq.'+key,select:'value,expires_at'}); const [r]=await rest('GET','?'+q); if(!r||r.expires_at&&Date.parse(r.expires_at)<=Date.now())return null; return type==='json'?r.value:JSON.stringify(r.value)},async put(key,value,opts={}){await rest('POST','?on_conflict=key',{key,value:JSON.parse(value),expires_at:opts.expirationTtl?new Date(Date.now()+opts.expirationTtl*1000).toISOString():null,updated_at:new Date().toISOString()})},async delete(key){await rest('DELETE','?'+new URLSearchParams({key:'eq.'+key}))}};
const files={'/':'index.html','/index.html':'index.html','/banks.json':'banks.json','/p2p.json':'p2p.json','/rate-history.json':'rate-history.json','/rate.json':'rate.json','/sw.js':'sw.js','/manifest.webmanifest':'manifest.webmanifest','/apple-touch-icon.png':'apple-touch-icon.png','/icon-192.png':'icon-192.png','/icon-512.png':'icon-512.png'};
const mime={html:'text/html; charset=utf-8',json:'application/json',js:'text/javascript; charset=utf-8',webmanifest:'application/manifest+json',png:'image/png'};
let queue=Promise.resolve();
let p2pRunning=false;
function serial(fn){const next=queue.then(fn,fn);queue=next.catch(()=>{});return next;}
function reply(res,status,obj){res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store'});res.end(JSON.stringify(obj));}
const server=http.createServer(async(req,res)=>{try{
 const url=new URL(req.url,'http://localhost');
 if(url.pathname==='/health'){let db=false;if(configured)try{await env.DB.get('db','json');db=true}catch{}return reply(res,configured&&db?200:503,{ok:configured&&db,configured,database:db});}
 if(url.pathname==='/jobs/backup'&&req.method==='POST'){
  const secret=env.BACKUP_CRON_SECRET||'', got=String(req.headers.authorization||''), expected='Bearer '+secret;
  if(secret.length<32||Buffer.byteLength(got)!==Buffer.byteLength(expected)||!timingSafeEqual(Buffer.from(got),Buffer.from(expected)))return reply(res,403,{error:'forbidden'});
  if(!configured)return reply(res,503,{error:'not_configured'});
  const started=Date.now();try{const result=await serial(()=>makeBackup(env,'daily'));await recordJob(env,'backup',{ok:true,ms:Date.now()-started});return reply(res,200,{ok:true,...result})}catch{await recordJob(env,'backup',{ok:false,ms:Date.now()-started});return reply(res,502,{error:'backup_failed'})}
 }
 if(url.pathname==='/jobs/p2p'&&req.method==='POST'){
  const secret=env.P2P_CRON_SECRET||'',got=String(req.headers.authorization||'');const expected='Bearer '+secret;
  if(secret.length<32||Buffer.byteLength(got)!==Buffer.byteLength(expected)||!timingSafeEqual(Buffer.from(got),Buffer.from(expected)))return reply(res,403,{error:'forbidden'});
  if(!configured)return reply(res,503,{error:'not_configured'});
  // Only one scheduled job may be queued or running per server process.
  if(p2pRunning)return reply(res,200,{ok:true,skipped:true,reason:'p2p_already_running'});
  p2pRunning=true;
  const started=Date.now();try{const result=await serial(()=>tick(env,telegramCall(env.TELEGRAM_BOT_TOKEN?.trim())));await recordJob(env,'p2p',{ok:true,ms:Date.now()-started,checked:result.checked,sent:result.sent,failed:result.failed,marketUpdated:result.updated||null});return reply(res,200,{ok:true,...result})}catch{await recordJob(env,'p2p',{ok:false,ms:Date.now()-started});return reply(res,502,{error:'rates_or_database_unavailable'})}finally{p2pRunning=false} 
 }
 if(req.method==='GET'&&['/p2p.json','/rate-history.json'].includes(url.pathname)){
  if(!configured)return reply(res,503,{error:'not_configured'});
  try{return reply(res,200,url.pathname==='/p2p.json'?await rates(env):await history(env))}catch{return reply(res,502,{error:'rates_unavailable'})}
 }
 if(req.method==='GET'&&Object.hasOwn(files,url.pathname)){const f=files[url.pathname];res.writeHead(200,{'content-type':mime[f.split('.').pop()],'cache-control':'no-cache','x-content-type-options':'nosniff'});return res.end(await readFile(root+f));}
 if(!/^\/(login|me|sync|rate|auth\/google\/|security\/|admin\/|messages|telegram\/|push\/)/.test(url.pathname))return reply(res,404,{error:'not_found'});
 if(!configured)return reply(res,503,{error:'not_configured'});
 const chunks=[];let size=0;for await(const chunk of req){size+=chunk.length;if(size>(url.pathname==='/admin/backup/restore'?12*1024*1024:1024*1024))return reply(res,413,{error:'too_large'});chunks.push(chunk)}
 let body=Buffer.concat(chunks);const h=new Headers();for(const [k,v] of Object.entries(req.headers))if(v!==undefined)h.set(k,Array.isArray(v)?v.join(', '):v);
 h.set('CF-Connecting-IP',String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'unknown').split(',').at(-1).trim());
 if(url.pathname==='/admin/import'&&req.method==='POST'){let list=[];try{const d=JSON.parse(env.LEGACY_USERS_JSON||'[]');list=(Array.isArray(d)?d:d.users||[]).map(u=>({...u,lh:u.h||u.lh}));}catch{return reply(res,400,{error:'invalid_import_config'})}body=Buffer.from(JSON.stringify({users:list}));}
 const request=new Request('http://localhost'+url.pathname+url.search,{method:req.method,headers:h,...(['GET','HEAD'].includes(req.method)?{}:{body})});
 const run=async()=>api.fetch(request,env,{waitUntil(p){p.catch(()=>{})}});
 const response=await (['/rate','/admin/monitor'].includes(url.pathname)?run():serial(run));const outHeaders=Object.fromEntries(response.headers);if(response.headers.getSetCookie().length)outHeaders['set-cookie']=response.headers.getSetCookie();res.writeHead(response.status,outHeaders);res.end(Buffer.from(await response.arrayBuffer()));
 }catch(e){console.error('Request failed:',e.message);if(!res.headersSent)reply(res,500,{error:'server_error'});else res.end();}});
server.listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log('Monera server ready'));
