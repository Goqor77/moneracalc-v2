// Personal cash ledger. All monetary amounts are integer hundredths of currency.
export function walletRoutes({json,readToken}) {
 return async (env,req)=>{
  const tk=await readToken(env,req,true);
  if(tk?.denied)return json(env,{error:tk.denied},403);
  if(!tk||!(tk.r==='u'||tk.r==='a'&&tk.s==='admin'))return json(env,{error:'unauthorized'},401);
  const key='wallet:v1:'+tk.s;
  const state=await env.DB.get(key,'json')||{revision:0,accounts:[],entries:[]};
  if(req.method==='GET')return json(env,state);
  const fail=(error,status=400)=>json(env,{error},status);
  let b;try{b=await req.json()}catch{return fail('bad_request')}
  if(!b||typeof b!=='object')return fail('bad_request');
  if(typeof b.id!=='string'||!/^[a-zA-Z0-9_-]{16,80}$/.test(b.id))return fail('bad_request');
  if(state.entries.some(e=>e.id===b.id)||state.accounts.some(a=>a.id===b.id))return json(env,state);
  if(b.revision!==state.revision)return fail('conflict',409);
  const next=structuredClone(state), find=id=>next.accounts.find(a=>a.id===id), now=Date.now();
  const valid=n=>Number.isSafeInteger(n)&&n>0&&n<=1e12;
  if(b.action==='account'){
   if(next.accounts.length>=50)return fail('account_limit');
   if(typeof b.name!=='string'||!b.name.trim()||b.name.length>80||!['RUB','AMD','USD','EUR','USDT'].includes(b.currency))return fail('bad_account');
   next.accounts.push({id:b.id,name:b.name.trim(),currency:b.currency,balance:0});
  }else{
   if(next.entries.length>=2000)return fail('entry_limit');
   const a=find(b.account);if(!a||!valid(b.amount)||!['deposit','withdraw','fee','transfer'].includes(b.action))return fail('bad_operation');
   if(typeof b.note!=='string'||b.note.length>300)return fail('bad_note');
   const delta=b.action==='deposit'?b.amount:-b.amount;
   if(a.balance+delta<0)return fail('insufficient');
   if(a.balance+delta>1e14)return fail('amount_limit');
   let dest=null;
   if(b.action==='transfer'){
    dest=find(b.to);if(!dest||dest.id===a.id||dest.currency!==a.currency)return fail('bad_transfer');
    if(dest.balance+b.amount>1e14)return fail('amount_limit');dest.balance+=b.amount;
   }
   a.balance+=delta;next.entries.push({id:b.id,ts:now,type:b.action,account:a.id,to:dest?.id||null,amount:b.amount,note:b.note.trim()});
  }
  next.revision++;await env.DB.put(key,JSON.stringify(next));return json(env,next);
 };
}
