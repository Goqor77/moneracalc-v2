// Read-only system diagnostics. No account details, keys, URLs, or raw upstream errors returned.
const stamp=()=>Date.now();
const min=60000;
const validTime=x=>Number.isFinite(x)&&x>0&&x<=stamp()+min;
const item=(id,status,detail,extra={})=>({id,status,detail,...extra});
const jobKey=k=>'monitor:job:'+k;
export async function recordJob(env,k,result){
 try{await env.DB.put(jobKey(k),JSON.stringify({ts:stamp(),...result}),{expirationTtl:7*86400});}catch{console.warn('Monitor: job status not saved');}
}
async function safe(fn){try{return {ok:true,value:await fn()}}catch{return {ok:false}}}
async function requestJson(url,opts={}){const r=await fetch(url,{...opts,signal:AbortSignal.timeout(7000)});if(!r.ok)throw Error('upstream');return r.json();}
function supa(env,path,body){return requestJson(env.SUPABASE_URL.replace(/\/$/,'')+path,{method:'POST',headers:{apikey:env.SUPABASE_SERVICE_ROLE_KEY,Authorization:'Bearer '+env.SUPABASE_SERVICE_ROLE_KEY,'Content-Type':'application/json'},body:JSON.stringify(body)});}
function tg(env,method){return requestJson('https://api.telegram.org/bot'+env.TELEGRAM_BOT_TOKEN.trim()+'/'+method,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});}
function ageStatus(ts,max){return !validTime(ts)?'unknown':stamp()-ts>max?'warning':'ok'}
function job(id,x,max){if(!validTime(x?.ts))return item(id,'unknown','Нет данных о завершённых запусках после обновления');const status=x.ok?ageStatus(x.ts,max):'error';return item(id,status,x.ok?(status==='warning'?'Последний успешный запуск давно':'Последний запуск завершён'):'Последний запуск завершился ошибкой',{at:x.ts,...(Number.isFinite(x.ms)?{ms:x.ms}:{}),...(id==='p2pJob'?{checked:x.checked??0,sent:x.sent??0,failed:x.failed??0}:{})});}
async function collect(env){
 const rows=[item('render','ok','Сервер отвечает',{uptime:Math.floor(process.uptime())})];
 const start=stamp();const db=await safe(()=>env.DB.get('db','json'));const dbms=stamp()-start;
 rows.push(item('database',db.ok?'ok':'error',db.ok?'Чтение базы успешно':'База не отвечает',{ms:dbms}));
 const read=key=>safe(()=>env.DB.get(key,'json'));
 const [state,market,rapira,pj,bj,cron,storage,hook]=await Promise.all([
  read('telegram:v2'),read('p2p:rates:v2'),read('notice:rapira'),read(jobKey('p2p')),read(jobKey('backup')),
  safe(()=>supa(env,'/rest/v1/rpc/monera_monitor_metrics',{})),
  safe(()=>supa(env,'/storage/v1/object/list/monera-private-backups',{prefix:'',limit:100,offset:0,sortBy:{column:'created_at',order:'desc'}})),
  env.TELEGRAM_BOT_TOKEN?.trim()?safe(()=>tg(env,'getWebhookInfo')):Promise.resolve({ok:false})
 ]);
 const t=state.value, h=hook.value?.result, expected=(env.PUBLIC_BASE_URL||'').replace(/\/$/,'')+'/telegram/webhook';
 if(!env.TELEGRAM_BOT_TOKEN?.trim())rows.push(item('telegram','warning','Токен не настроен'));
 else if(!state.ok||!hook.ok||!hook.value?.ok)rows.push(item('telegram','error','Не удалось проверить Telegram или настройки'));
 else if(!t?.enabled)rows.push(item('telegram','warning','Бот выключен в Monera'));
 else if(!env.TELEGRAM_WEBHOOK_SECRET||!h?.url||h.url!==expected)rows.push(item('telegram','error','Webhook не настроен или адрес не совпадает'));
 else {const pending=Number(h.pending_update_count)||0,lastError=Number(h.last_error_date)*1000,recent=validTime(lastError)&&stamp()-lastError<15*min;rows.push(item('telegram',pending||recent?'warning':'ok',pending||recent?'Есть ожидающие сообщения или недавняя ошибка доставки':'Webhook зарегистрирован; API отвечает',{pending,lastError:validTime(lastError)?lastError:null}));}
 for(const [id,r,ts,max] of [['binance',market,market.value?.updated,3*min],['rapira',rapira,rapira.value?.ts,10*min]]){
  const status=r.ok?ageStatus(ts,max):'error';rows.push(item(id,status,status==='ok'?'Последние сохранённые курсы актуальны':status==='warning'?'Последние данные устарели':status==='unknown'?'Свежих данных пока нет':'Не удалось прочитать курсы',{at:validTime(ts)?ts:null}));}
 const p=job('p2pJob',pj.value,3*min);if(p.status==='ok'&&!pj.value?.marketUpdated){p.status='warning';p.detail='Задача завершена без обновления рынка (проверьте Telegram)';}else if(p.status==='ok'&&p.failed>0){p.status='warning';p.detail='Проверка завершена, есть ошибки доставки';}rows.push(p);
 rows.push(job('backupJob',bj.value,26*60*min));
 if(storage.ok&&Array.isArray(storage.value)){
  const backups=storage.value.filter(x=>/^(daily|manual|before-restore)-.*\.json$/.test(x.name||''));const daily=backups.filter(x=>x.name.startsWith('daily-'));const latest=Math.max(0,...daily.map(x=>Date.parse(x.created_at)||0));const status=ageStatus(latest,26*60*min);rows.push(item('backupStorage',status,status==='ok'?'Ежедневная копия найдена':status==='warning'?'Ежедневная копия устарела':'Ежедневных копий пока нет',{at:latest||null,count:backups.length,bytes:backups.reduce((s,x)=>s+(Number(x.metadata?.size)||0),0)}));
 }else rows.push(item('backupStorage','error','Не удалось прочитать закрытое хранилище'));
 const c=cron.value;const jobs=[];
 if(cron.ok&&c&&Array.isArray(c.jobs))for(const n of ['monera-p2p-every-minute','monera-daily-maintenance','monera-daily-backup']){
  const j=c.jobs.find(x=>x.name===n), expected=n==='monera-p2p-every-minute'?'* * * * *':n==='monera-daily-maintenance'?'15 0 * * *':'0 0 * * *';const ts=Date.parse(j?.lastStart)||0;const max=n==='monera-p2p-every-minute'?3*min:26*60*min;const status=!j||!j.active?'warning':j.lastStatus==='failed'?'error':j.schedule!==expected?'warning':ageStatus(ts,max);jobs.push({name:n,status,schedule:j?.schedule||null,active:!!j?.active,lastStatus:j?.lastStatus||null,at:ts||null});
 }
 return {at:stamp(),rows,jobs,metrics:cron.ok&&c?{dbBytes:Number(c.dbBytes)||null,tableBytes:Number(c.tableBytes)||null,cronAvailable:!!c.cronAvailable}:null};
}
let cache=null,pending=null;
export async function monitor(env){if(cache&&stamp()-cache.at<30000)return cache;if(pending)return pending;pending=collect(env);try{return cache=await pending}finally{pending=null}}
