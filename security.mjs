import {randomBytes,createHmac,createCipheriv,createDecipheriv,timingSafeEqual} from 'node:crypto';
import QRCode from './security-qr.cjs';
const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const rand=()=>randomBytes(32).toString('base64url');
const now=()=>Date.now();
const freshMs=10*60e3, challengeMs=5*60e3;
const mac=(env,purpose,value)=>createHmac('sha256',env.APP_SECRET).update(purpose+'\0'+value).digest();
const same=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
export function base32(bytes){let n=0,v=0,out='';for(const b of bytes){v=(v<<8)|b;n+=8;while(n>=5){out+=alphabet[(v>>>(n-5))&31];n-=5;}}if(n)out+=alphabet[(v<<(5-n))&31];return out;}
function from32(s){let n=0,v=0,out=[];for(const c of s){const x=alphabet.indexOf(c);if(x<0)throw Error('base32');v=(v<<5)|x;n+=5;if(n>=8){out.push((v>>>(n-8))&255);n-=8;}}return Buffer.from(out);}
export function totp(secret,step=Math.floor(now()/30000)){const t=Buffer.alloc(8);t.writeBigUInt64BE(BigInt(step));const h=createHmac('sha1',from32(secret)).update(t).digest();return String((h.readUInt32BE(h[19]&15)&0x7fffffff)%1000000).padStart(6,'0');}
function seal(env,uid,secret){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',mac(env,'totp-key','v1'),iv);c.setAAD(Buffer.from(uid));return {iv:iv.toString('base64url'),data:Buffer.concat([c.update(secret,'utf8'),c.final()]).toString('base64url'),tag:c.getAuthTag().toString('base64url')};}
function unseal(env,uid,box){const d=createDecipheriv('aes-256-gcm',mac(env,'totp-key','v1'),Buffer.from(box.iv,'base64url'));d.setAAD(Buffer.from(uid));d.setAuthTag(Buffer.from(box.tag,'base64url'));return Buffer.concat([d.update(Buffer.from(box.data,'base64url')),d.final()]).toString('utf8');}
export const rootVersion=env=>mac(env,'root-password-version',String(env.ADMIN_PASSWORD||'')).toString('hex');
export function stateFor(db,uid){if(uid==='admin')return db.rootSecurity??={};const u=db.users.find(x=>x.id===uid);return u?(u.security??={}):null;}
export function versionFor(env,db,uid){return uid==='admin'?rootVersion(env):db.users.find(x=>x.id===uid)?.sessionVersion||0;}
export function liveSession(sec,sid,v){return typeof sid==='string'&&sec?.sessions?.find(s=>s.id===sid&&s.version===v&&s.expires>now());}
function prune(sec,v){sec.sessions=(sec.sessions||[]).filter(s=>s.expires>now()&&s.version===v).slice(0,30);}
export function createSession(env,db,uid,req,method){const sec=stateFor(db,uid),v=versionFor(env,db,uid);prune(sec,v);const time=now(),id=rand();sec.sessions.unshift({id,version:v,created:time,expires:time+(uid==='admin'?2*3600e3:30*86400e3),device:String(req?.headers.get('user-agent')||'Неизвестное устройство').slice(0,240),method});sec.sessions=sec.sessions.slice(0,30);return id;}
function isLocked(sec){return sec.attempts?.until>now()&&(sec.attempts?.n||0)>=5;}
function failAttempt(sec){const a=sec.attempts;sec.attempts={n:(a?.until>now()?a.n:0)+1,until:a?.until>now()?a.until:now()+300000};}
function checkCode(env,uid,sec,code,allowRecovery=true){const value=String(code||'').trim();if(/^\d{6}$/.test(value)){const secret=unseal(env,uid,sec.factor),step=Math.floor(now()/30000);for(const i of [step,step-1,step+1])if(i>(sec.lastStep??-1)&&same(totp(secret,i),value)){sec.lastStep=i;return true;}return false;}if(allowRecovery){const normalized=value.replace(/[\s-]/g,'').toUpperCase();if(!/^[A-F0-9]{20}$/.test(normalized))return false;const h=mac(env,'recovery:'+uid,normalized).toString('hex'),i=(sec.recovery||[]).findIndex(x=>same(x,h));if(i>=0){sec.recovery.splice(i,1);return true;}}return false;}
function makeRecovery(env,uid,sec){const codes=Array.from({length:10},()=>randomBytes(10).toString('hex').toUpperCase().match(/.{1,5}/g).join('-'));sec.recovery=codes.map(c=>mac(env,'recovery:'+uid,c.replaceAll('-','')).toString('hex'));return codes;}
function qrMatrix(uri){const q=new QRCode(-1,0);q.addData(uri);q.make();return q.modules.map(row=>row.map(x=>x?1:0).join(''));}
export async function beginLogin(env,db,uid,method){const sec=stateFor(db,uid);if(!sec?.factor)return null;const ticket=rand();await env.DB.put('security:challenge:'+ticket,JSON.stringify({uid,method,v:versionFor(env,db,uid),generation:sec.generation}),{expirationTtl:challengeMs/1000});return {twoFactorRequired:true,ticket,expiresIn:challengeMs/1000};}
export function securityRoutes({json,readToken,getDb,saveDb,issueLogin}){return async(env,req,url)=>{
 const p=url.pathname,error=(error,status=400)=>json(env,{error},status);
 let body={};if(req.method==='POST'){try{body=await req.json();if(!body||typeof body!=='object')return error('bad_request');}catch{return error('bad_request');}}
 if(p==='/security/verify'&&req.method==='POST'){
  const db=await getDb(env);const ticket=String(body.ticket||'');if(!/^[\w-]{43}$/.test(ticket))return error('challenge_expired',401);
  const key='security:challenge:'+ticket,c=await env.DB.get(key,'json');if(!c)return error('challenge_expired',401);
  const u=c.uid==='admin'?null:db.users.find(x=>x.id===c.uid);if(c.uid!=='admin'&&(!u||u.blocked)){await env.DB.delete(key);return error(u?.pending?'pending':'blocked',403);}
  const sec=stateFor(db,c.uid);if(!sec?.factor||c.v!==versionFor(env,db,c.uid)||sec.generation!==c.generation){await env.DB.delete(key);return error('challenge_expired',401);}
  if(isLocked(sec))return error('two_factor_locked',429);
  if(!checkCode(env,c.uid,sec,body.code)){failAttempt(sec);await saveDb(env,db);return error('bad_code',400);}
  delete sec.attempts;await env.DB.delete(key);return json(env,await issueLogin(env,db,c.uid,req,c.method));
 }
 const tk=await readToken(env,req,true);if(tk?.denied)return error(tk.denied,403);if(!tk)return error('unauthorized',401);
 // readToken can update lastSeen; read fresh DB before making changes.
 const d=await getDb(env),uid=tk.s,sec=stateFor(d,uid),v=versionFor(env,d,uid),session=liveSession(sec,tk.sid,v);if(!session)return error('unauthorized',401);
 const status=()=>({enabled:!!sec.factor,recoveryRemaining:(sec.recovery||[]).length,recent:now()-session.created<=freshMs,sessions:(sec.sessions||[]).filter(s=>s.expires>now()&&s.version===v).map(({id,created,expires,device,method})=>({id,created,expires,device,method,current:id===tk.sid}))});
 if(p==='/security/status'&&req.method==='GET')return json(env,status());
 if(req.method!=='POST')return error('not_found',404);
 if(p==='/security/logout'||p==='/security/revoke'){
  const id=p.endsWith('/logout')?tk.sid:body.id;if(typeof id!=='string')return error('bad_request');sec.sessions=(sec.sessions||[]).filter(s=>s.id!==id);await saveDb(env,d);return json(env,{ok:true,current:id===tk.sid});
 }
 if(!['/security/setup','/security/enable','/security/disable','/security/recovery'].includes(p))return error('not_found',404);
 if(now()-session.created>freshMs)return error('reauth_required',403);
 if(p==='/security/setup'){
  if(sec.factor)return error('already_enabled',409);const secret=base32(randomBytes(20)),uri='otpauth://totp/Monera:'+encodeURIComponent(uid==='admin'?'Main administrator':uid)+'?secret='+secret+'&issuer=Monera&algorithm=SHA1&digits=6&period=30';
  await env.DB.put('security:setup:'+uid,JSON.stringify({sid:tk.sid,factor:seal(env,uid,secret),generation:sec.generation||null}),{expirationTtl:600});return json(env,{secret,qr:qrMatrix(uri)});
 }
 if(isLocked(sec))return error('two_factor_locked',429);
 if(p==='/security/enable'){
  const key='security:setup:'+uid,setup=await env.DB.get(key,'json');if(sec.factor||!setup||setup.sid!==tk.sid||setup.generation!==(sec.generation||null))return error('setup_expired',409);
  const trial={factor:setup.factor};if(!checkCode(env,uid,trial,body.code,false)){failAttempt(sec);await saveDb(env,d);return error('bad_code');}
  sec.factor=setup.factor;sec.lastStep=trial.lastStep;sec.generation=rand();const codes=makeRecovery(env,uid,sec);delete sec.attempts;sec.sessions=[];await env.DB.delete(key);await saveDb(env,d);return json(env,{ok:true,codes,relogin:true});
 }
 if(!sec.factor)return error('not_enabled',409);
 if(!checkCode(env,uid,sec,body.code,p==='/security/disable')){failAttempt(sec);await saveDb(env,d);return error('bad_code');}
 delete sec.attempts;
 if(p==='/security/disable'){delete sec.factor;delete sec.recovery;delete sec.lastStep;sec.generation=rand();sec.sessions=[];await saveDb(env,d);return json(env,{ok:true,relogin:true});}
 if(p==='/security/recovery'){const codes=makeRecovery(env,uid,sec);await saveDb(env,d);return json(env,{ok:true,codes});}
 return error('not_found',404);
};}
