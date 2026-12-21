import {liveSession} from './security.mjs';
import {randomBytes,createHash,createHmac,timingSafeEqual,createPublicKey,verify} from 'node:crypto';
const rand=()=>randomBytes(32).toString('base64url');
const cookie=(name,value,maxAge)=>`${name}=${value}; Path=/auth/google/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const readCookie=(req,name)=>(req.headers.get('cookie')||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(name+'='))?.slice(name.length+1)||'';
const mac=(env,s)=>createHmac('sha256',env.APP_SECRET).update('google:'+s).digest('base64url');
function seal(env,obj){const s=Buffer.from(JSON.stringify(obj)).toString('base64url');return s+'.'+mac(env,s)}
function unseal(env,value){try{const [s,sig,...rest]=value.split('.');const good=mac(env,s);if(rest.length||!sig||sig.length!==good.length||!timingSafeEqual(Buffer.from(sig),Buffer.from(good)))return null;const o=JSON.parse(Buffer.from(s,'base64url'));return o.exp>Date.now()?o:null}catch{return null}}
const redirect=(location,c)=>new Response(null,{status:303,headers:{location,'cache-control':'no-store','referrer-policy':'no-referrer',...(c?{'set-cookie':c}:{})}});
const withCookie=(r,c)=>{r.headers.set('set-cookie',c);return r};
function config(env){try{const u=new URL(env.PUBLIC_BASE_URL);if(u.protocol!=='https:'||u.pathname!=='/'||u.search||u.hash||u.username||u.password||!env.GOOGLE_CLIENT_ID||!env.GOOGLE_CLIENT_SECRET)return null;return {base:u.origin,uri:u.origin+'/auth/google/callback'}}catch{return null}}
async function verifyId(env,id,nonce){const [a,b,c,...rest]=String(id||'').split('.');if(rest.length||!a||!b||!c)throw Error('token');const h=JSON.parse(Buffer.from(a,'base64url')),p=JSON.parse(Buffer.from(b,'base64url'));if(h.alg!=='RS256'||!h.kid)throw Error('alg');const r=await fetch('https://www.googleapis.com/oauth2/v3/certs',{signal:AbortSignal.timeout(10000)});if(!r.ok)throw Error('jwks');const key=(await r.json()).keys.find(k=>k.kid===h.kid&&k.kty==='RSA');if(!key||!verify('RSA-SHA256',Buffer.from(a+'.'+b),createPublicKey({key,format:'jwk'}),Buffer.from(c,'base64url')))throw Error('signature');const now=Date.now()/1000;if(!['https://accounts.google.com','accounts.google.com'].includes(p.iss)||p.aud!==env.GOOGLE_CLIENT_ID||(p.azp&&p.azp!==env.GOOGLE_CLIENT_ID)||!Number.isFinite(p.exp)||p.exp<=now||!Number.isFinite(p.iat)||p.iat>now+60||p.nonce!==nonce||typeof p.sub!=='string'||!p.sub||p.email_verified!==true||typeof p.email!=='string')throw Error('claims');return p}
export function googleRoutes({json,readToken,getDb,saveDb,newId,userLogin,audit,revoke}){
 return async(env,req,url)=>{
 const p=url.pathname, cfg=config(env), error=(code,status=400)=>json(env,{error:code},status);
 if(p==='/auth/google/status'&&req.method==='GET'){const t=await readToken(env,req);const u=t&&t.s!=='admin'?(await getDb(env)).users.find(x=>x.id===t.s):null;return json(env,{enabled:!!cfg,linked:!!u?.googleSub,email:u?.googleEmail||''})}
 if(!cfg)return error('google_not_configured',503);
 const origin=req.headers.get('origin');if(req.method==='POST'&&origin!==cfg.base)return error('forbidden',403);
 if((p==='/auth/google/start'&&req.method==='GET')||(p==='/auth/google/link'&&req.method==='POST')){
 let uid=null,version=0,sid=null;if(p.endsWith('/link')){const t=await readToken(env,req);if(!t||t.r!=='u')return error('unauthorized',401);uid=t.s;version=t.v||0;sid=t.sid;}
 const state=rand(),nonce=rand(),verifier=rand();const q=new URLSearchParams({client_id:env.GOOGLE_CLIENT_ID,redirect_uri:cfg.uri,response_type:'code',scope:'openid email profile',state,nonce,code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',prompt:'select_account'});
 const dest='https://accounts.google.com/o/oauth2/v2/auth?'+q, c=cookie('monera_gstate',seal(env,{state,nonce,verifier,uid,version,sid,exp:Date.now()+600000}),600);
 return uid?withCookie(json(env,{url:dest}),c):redirect(dest,c);
 }
 if(p==='/auth/google/callback'&&req.method==='GET'){
 const st=unseal(env,readCookie(req,'monera_gstate')), clear=cookie('monera_gstate','',0), fail=code=>redirect('/?google='+code,clear);
 if(!st||st.state!==url.searchParams.get('state')||!url.searchParams.get('code'))return fail('cancelled');
 try{
 const r=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({code:url.searchParams.get('code'),client_id:env.GOOGLE_CLIENT_ID,client_secret:env.GOOGLE_CLIENT_SECRET,redirect_uri:cfg.uri,grant_type:'authorization_code',code_verifier:st.verifier}),signal:AbortSignal.timeout(15000)});if(!r.ok)return fail('failed');const tok=await r.json(),g=await verifyId(env,tok.id_token,st.nonce);
 const db=await getDb(env);let u=db.users.find(x=>x.googleSub===g.sub);
 if(st.uid){const target=db.users.find(x=>x.id===st.uid);if(!target||target.blocked||(target.sessionVersion||0)!==st.version||!liveSession(target.security,st.sid,st.version))return fail('unauthorized');if((u&&u!==target)||(target.googleSub&&target.googleSub!==g.sub))return fail('already_linked');target.googleSub=g.sub;target.googleEmail=g.email;audit(db,target.id,'link_google',target.id);await saveDb(env,db);return fail('linked');}
 if(!u){u={id:newId(),first:String(g.given_name||g.name||'Google').slice(0,40),last:String(g.family_name||'Пользователь').slice(0,40),pct:'',canPct:true,googleSub:g.sub,googleEmail:g.email,blocked:true,pending:true};db.users.push(u);audit(db,u.id,'register_google',u.id);await saveDb(env,db);return fail('pending');}
 if(u.blocked)return fail(u.pending?'pending':'blocked');
 const ticket=rand();await env.DB.put('google:ticket:'+ticket,JSON.stringify({uid:u.id,v:u.sessionVersion||0}),{expirationTtl:120});
 const out=redirect('/?google=done',cookie('monera_gticket',ticket,120));out.headers.append('set-cookie',clear);return out;
 }catch{return fail('failed')}
 }
 if(p==='/auth/google/finish'&&req.method==='POST'){
 const ticket=readCookie(req,'monera_gticket'),clear=cookie('monera_gticket','',0);if(!/^[A-Za-z0-9_-]{43}$/.test(ticket))return withCookie(error('unauthorized',401),clear);
 const k='google:ticket:'+ticket,t=await env.DB.get(k,'json');if(!t)return withCookie(error('unauthorized',401),clear);await env.DB.delete(k);const db=await getDb(env),u=db.users.find(x=>x.id===t.uid);if(!u||u.blocked||(u.sessionVersion||0)!==t.v)return withCookie(error('unauthorized',401),clear);return withCookie(json(env,await userLogin(env,db,u,req,'google')),clear);
 }
 return error('not_found',404);
 };
}
