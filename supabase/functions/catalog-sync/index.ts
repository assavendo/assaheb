import { adminClient, authContext, dnaRequest, errorJson, isAdmin, json, preflight, safeError } from '../_shared/platform.ts';

function listFrom(value: unknown): Record<string, unknown>[] {
  if (Array.isArray(value)) return value.filter((x): x is Record<string, unknown> => !!x && typeof x === 'object');
  if (!value || typeof value !== 'object') return [];
  const obj=value as Record<string,unknown>;
  for (const key of ['items','products','tlds','packages','data','results','result']) {
    const v=obj[key]; if(Array.isArray(v)) return v.filter((x):x is Record<string,unknown>=>!!x&&typeof x==='object');
    if(v&&typeof v==='object'){const nested=listFrom(v);if(nested.length)return nested;}
  }
  return [];
}
const val=(o:Record<string,unknown>,keys:string[])=>keys.map(k=>o[k]).find(v=>v!==null&&v!==undefined);
function moneyMinor(value: unknown, currency: string) {
  if(value===null||value===undefined||value==='') return null;
  const number=Number(String(value).replace(',','.'));
  if(!Number.isFinite(number)||number<0)return null;
  const zero=['BIF','CLP','DJF','GNF','ISK','JPY','KMF','KRW','PYG','RWF','UGX','VND','VUV','XAF','XOF','XPF'];
  const three=['BHD','IQD','JOD','KWD','LYD','OMR','TND'];
  const factor=zero.includes(currency)?1:three.includes(currency)?1000:100;
  return Math.round(number*factor);
}
function safeMetadata(row:Record<string,unknown>){
  const allow=['attributes','eligibility','restrictions','dnssec','privacy','features','limitations','periods','validation','san','wildcard','panel','operatingSystem','brand','category'];
  return Object.fromEntries(allow.filter(k=>row[k]!==undefined).map(k=>[k,row[k]]));
}
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const auth=await authContext(req);if(!auth)return errorJson('unauthorized','Authentification requise.',401);
  const user=auth.user;const db=adminClient();if(!await isAdmin(db,user.id))return errorJson('forbidden','Accès réservé à l’administration.',403);
  if(auth.claims.aal!=='aal2')return errorJson('mfa_required','Une session MFA de niveau 2 est obligatoire pour cette opération.',403);
  const request=await req.json().catch(()=>({}));
  const types=Array.isArray(request.types)?request.types:['domain','ssl','hosting'];
  if(types.some((x:string)=>!['domain','ssl','hosting'].includes(x)))return errorJson('invalid_type','Type de catalogue invalide.',400);
  const pathByType:Record<string,string>={domain:Deno.env.get('DNA_TLD_CATALOG_PATH')??'/tlds',ssl:Deno.env.get('DNA_SSL_CATALOG_PATH')??'/products/ssls',hosting:Deno.env.get('DNA_HOSTING_PACKAGES_PATH')??'/hostings/packages'};
  const summaries=[];
  for(const type of types as string[]){
   const {data:run,error:runError}=await db.from('catalog_sync_runs').insert({provider:'dna',product_type:type,status:'running'}).select('id').single();
   if(runError)throw runError;
   try{
    const result=await dnaRequest(pathByType[type],'GET');
    if(!result.response.ok)throw new Error(`dna_${type}_catalog_http_${result.response.status}`);
    const rows=listFrom(result.data);
    if(!rows.length)throw new Error(`dna_${type}_catalog_empty_or_unrecognized`);
    let added=0,updated=0;
    const mapped=[];
    for(const row of rows){
      const currency=String(val(row,['currency','Currency','CurrencyCode'])??Deno.env.get('DNA_CURRENCY')??'USD').toUpperCase().slice(0,3);
      const rawSku=val(row,['sku','SKU','tld','TLD','extension','Extension','productId','ProductId','id','Id','packageId','PackageId']);
      if(rawSku===undefined)continue;
      const sku=type==='domain'?`.${String(rawSku).replace(/^\./,'').toLowerCase()}`:String(rawSku).trim();
      const name=String(val(row,['name','Name','productName','ProductName','description','Description','tld','TLD'])??sku);
      const providerId=String(val(row,['productId','ProductId','id','Id','packageId','PackageId','tldId','TldId'])??sku);
      const cost=moneyMinor(val(row,['resellerPrice','ResellerPrice','cost','Cost','buyPrice','BuyPrice','price','Price','registerPrice','RegisterPrice','registrationPrice']),currency);
      if(cost===null)continue;
      const periodsRaw=val(row,['periods','Periods','registrationPeriods','RegistrationPeriods']);
      const periods=Array.isArray(periodsRaw)?periodsRaw.map(Number).filter(x=>Number.isInteger(x)&&x>0&&x<=120):[];
      mapped.push({row,sku,name,providerId,currency,cost,periods,metadata:safeMetadata(row)});
    }
    if(!mapped.length)throw new Error(`dna_${type}_catalog_has_no_priced_items`);
    const {data:old}=await db.from('catalog_products').select('id,sku,published,sale_price_minor,renewal_price_minor,transfer_price_minor').eq('product_type',type).eq('provider','dna');
    const oldBySku=new Map((old??[]).map((x:any)=>[x.sku,x]));
    for(const batchStart of Array.from({length:Math.ceil(mapped.length/100)},(_,i)=>i*100)){
      const batch=mapped.slice(batchStart,batchStart+100);
      const payload=batch.map(x=>{const prior:any=oldBySku.get(x.sku);return {product_type:type,provider:'dna',provider_product_id:x.providerId,sku:x.sku,name:x.name,currency:x.currency,sale_price_minor:prior?.sale_price_minor??null,renewal_price_minor:prior?.renewal_price_minor??null,transfer_price_minor:prior?.transfer_price_minor??null,billing_period_months:x.periods[0]??null,periods_allowed:x.periods,published:Boolean(prior?.published&&prior?.sale_price_minor!==null),active:true,metadata:x.metadata,last_synced_at:new Date().toISOString(),stale_after:new Date(Date.now()+6*60*60*1000).toISOString()}});
      const {data:saved,error}=await db.from('catalog_products').upsert(payload,{onConflict:'provider,sku'}).select('id,sku,sale_price_minor,renewal_price_minor,transfer_price_minor');
      if(error)throw error;
      if(saved?.length){
        const costRows=saved.map((product:any)=>{const x=batch.find(y=>y.sku===product.sku)!;return {product_id:product.id,provider:'dna',provider_cost_minor:x.cost,currency:x.currency,captured_at:new Date().toISOString(),safe_metadata:{}}});
        const {error:costError}=await db.from('provider_catalog_costs').upsert(costRows,{onConflict:'product_id'});if(costError)throw costError;
        const priced=saved.filter((product:any)=>product.sale_price_minor!==null);
        if(priced.length){const {error:closeError}=await db.from('price_versions').update({valid_until:new Date().toISOString()}).in('product_id',priced.map((x:any)=>x.id)).is('valid_until',null);if(closeError)throw closeError;
          const prices=priced.map((product:any)=>{const x=batch.find(y=>y.sku===product.sku)!;return {product_id:product.id,currency:x.currency,group_key:'retail',provider_cost_minor:x.cost,sale_price_minor:product.sale_price_minor,renewal_price_minor:product.renewal_price_minor,transfer_price_minor:product.transfer_price_minor,source:'dna_catalog_sync'}});
          const {error:priceError}=await db.from('price_versions').insert(prices);if(priceError)throw priceError;}
        updated+=saved.filter((x:any)=>oldBySku.has(x.sku)).length;added+=saved.filter((x:any)=>!oldBySku.has(x.sku)).length;
      }
    }
    const {error:doneError}=await db.from('catalog_sync_runs').update({status:'success',finished_at:new Date().toISOString(),added_count:added,updated_count:updated,metadata:{itemCount:mapped.length,correlationId:result.correlationId}}).eq('id',run.id);if(doneError)throw doneError;
    summaries.push({type,status:'success',items:mapped.length,added,updated});
   }catch(error){
    const code=error instanceof Error?error.message:'sync_failed';
    await db.from('catalog_sync_runs').update({status:'failed',finished_at:new Date().toISOString(),error_summary:code.slice(0,160)}).eq('id',run.id);
    summaries.push({type,status:'failed',message:code.slice(0,160)});
   }
  }
  return json({results:summaries,completedAt:new Date().toISOString()});
 }catch(error){return safeError(error);}
});
