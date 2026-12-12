import { adminClient, dnaRequest, errorJson, json, preflight, rateAllowed, safeError, sha256 } from '../_shared/platform.ts';
const validDomain=(v:string)=>{const value=v.trim().toLowerCase().replace(/\.$/,'');return value.length<=253&&value.includes('.')&&!/\s|\/|@/.test(value)&&value.split('.').every(label=>label.length<=63&&/^[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?$/u.test(label))?value:null};
function eligibility(value:any):boolean|null{
 const rows=[value?.domains,value?.results,value?.items,value?.data,value?.result];
 for(const group of rows){if(Array.isArray(group)){const row=group[0];if(row){for(const key of ['eligible','canTransfer','transferAllowed','isTransferable','CanTransfer'])if(typeof row[key]==='boolean')return row[key];const status=String(row.status??row.transferStatus??'').toLowerCase();if(['eligible','available','ok'].includes(status))return true;if(['ineligible','locked','noteligible','unavailable'].includes(status))return false;}}}
 if(typeof value?.eligible==='boolean')return value.eligible;if(typeof value?.canTransfer==='boolean')return value.canTransfer;return null;
}
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const db=adminClient();const body=await req.json();const domain=typeof body.domain==='string'?validDomain(body.domain):null;const authCode=typeof body.authCode==='string'?body.authCode.trim():'';
  if(!domain||!authCode||authCode.length>300)return errorJson('invalid_transfer_input','Un domaine et son code EPP/Auth Code sont requis.',400);
  const ip=(req.headers.get('x-forwarded-for')??'unknown').split(',')[0].trim();const pepper=Deno.env.get('RATE_LIMIT_PEPPER');if(!pepper)return errorJson('server_not_configured','Le service de transfert n’est pas configuré.',503);
  if(!await rateAllowed(db,`domain-transfer:${await sha256(`${pepper}:${ip}`)}`,8,600))return errorJson('rate_limited','Trop de vérifications de transfert. Réessayez ultérieurement.',429);
  const domainField=Deno.env.get('DNA_TRANSFER_DOMAIN_FIELD')??Deno.env.get('DNA_DOMAIN_FIELD')??'domainName';const authField=Deno.env.get('DNA_TRANSFER_AUTH_FIELD')??'authCode';
  const result=await dnaRequest(Deno.env.get('DNA_TRANSFER_CHECK_PATH')??'/domains/transfers/check','POST',{[domainField]:domain,[authField]:authCode});
  if(!result.response.ok){console.warn('dna_transfer_check_failed',{status:result.response.status,correlationId:result.correlationId});return json({error:{code:'provider_error',message:'L’éligibilité du transfert n’a pas pu être confirmée.'},correlationId:result.correlationId},502)}
  const canTransfer=eligibility(result.data);const tld=`.${domain.split('.').at(-1)!.toLowerCase()}`;
  const {data:product}=await db.from('catalog_products').select('currency,transfer_price_minor,billing_period_months,periods_allowed,stale_after').eq('product_type','domain').eq('sku',tld).eq('published',true).eq('active',true).maybeSingle();
  const fresh=!!product&&(!product.stale_after||Date.parse(product.stale_after)>Date.now());
  return json({domain,eligible:canTransfer===true,availability:canTransfer===true?'available':canTransfer===false?'unavailable':'unknown',premium:false,price:fresh&&product.transfer_price_minor!==null?{amountMinor:product.transfer_price_minor,currency:product.currency,periodMonths:product.billing_period_months,renewalAmountMinor:null}:null,priceStale:!fresh,checkedAt:new Date().toISOString(),correlationId:result.correlationId});
 }catch(error){return safeError(error)}
});
