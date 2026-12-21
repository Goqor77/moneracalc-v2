// Read-only report API. No secrets, session tokens or Telegram IDs are returned.
export function reportRoutes({json,readToken,getDb}) {
 return async (env,req,url)=>{
  const tk=await readToken(env,req,true);
  if(tk?.denied)return json(env,{error:tk.denied},403);
  if(!tk)return json(env,{error:'unauthorized'},401);
  const selected=url.searchParams.get('employee'),root=tk.r==='a'&&tk.s==='admin';
  if(selected&&!root)return json(env,{error:'forbidden'},403);
  if(!root&&tk.r!=='u')return json(env,{error:'forbidden'},403);
  const id=selected||tk.s,kind=url.searchParams.get('kind');
  if(!['calc','wallet'].includes(kind))return json(env,{error:'bad_kind'},400);
  const from=Number(url.searchParams.get('from')||0),to=Number(url.searchParams.get('to')||8640000000000000);
  if(!Number.isSafeInteger(from)||!Number.isSafeInteger(to)||from<0||to<=from||to>8640000000000000)return json(env,{error:'bad_range'},400);
  const db=await getDb(env),u=db.users.find(x=>x.id===id);
  if(!u&&id!=='admin')return json(env,{error:'not_found'},404);
  const name=id==='admin'?'Главный администратор':[u.first,u.last].filter(Boolean).join(' ');
  const inRange=x=>Number.isFinite(x.ts)&&x.ts>=from&&x.ts<to;
  const num=x=>Number.isFinite(x)?x:null;
  const str=x=>typeof x==='string'?x:'';
  let rows=[],limited=false;
  if(kind==='calc'){
   const s=await env.DB.get('sync:'+id,'json'),h=s?.history||[];limited=h.length>=200;
   rows=h.filter(inRange).map(x=>{const m=/·\s*([\d\s.,]+?)\s*₽/.exec(x.title||'');return {ts:x.ts,name,from:str(x.from),to:str(x.to),rub:num(x.rub)??(m?num(Number(m[1].replace(/\s/g,'').replace(',','.'))):null),usd:num(x.usdPlat),profit:num(x.profit),pct:num(x.pct),note:str(x.note),title:str(x.title)};});
  }else{
   const s=await env.DB.get('wallet:v1:'+id,'json'),h=s?.entries||[],a=new Map((s?.accounts||[]).map(x=>[x.id,x]));limited=h.length>=2000;
   rows=h.filter(inRange).map(x=>({ts:x.ts,name,from:str(a.get(x.account)?.name),to:str(a.get(x.to)?.name),currency:str(a.get(x.account)?.currency),amount:Number.isSafeInteger(x.amount)?x.amount/100:null,type:str(x.type),note:str(x.note)}));
  }
  return json(env,{rows,limited});
 };
}
