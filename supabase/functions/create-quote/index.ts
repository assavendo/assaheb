import { adminClient, dnaRequest, errorJson, json, preflight, safeError, userFromRequest } from '../_shared/platform.ts';
import { encryptPrivatePayload } from '../_shared/pii.ts';

const domainOk=(v:string)=>/^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?)+$/u.test(v)&&v.length<=253;
const itemRows=(v:unknown)=>{if(Array.isArray(v))return v; if(v&&typeof v==='object'&&Array.isArray((v as any).items))return (v as any).items;return null};
function findAvailability(value:any, fqdn:string): boolean|null {
 const arrays=[value?.domains,value?.results,value?.items,value?.data,value?.result];
 for(const a of arrays){if(Array.isArray(a)){const row=a.find((x:any)=>String(x?.domainName??x?.domain??x?.fqdn??'').toLowerCase()===fqdn)||a[0];if(row){const flag=row.available??row.isAvailable??row.Available;if(typeof flag==='boolean')return flag;const s=String(row.status??row.availability??'').toLowerCase();if(['available','free'].includes(s))return true;if(['unavailable','taken','registered','reserved'].includes(s))return false;}}}
 return null;
}
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const user=await userFromRequest(req);if(!user)return errorJson('unauthorized','Connectez-vous pour créer un devis.',401);if(!user.email_confirmed_at)return errorJson('email_verification_required','Vérifiez votre adresse e-mail avant de commander.',403);
  const body=await req.json();const items=itemRows(body);
  if(!items||items.length<1||items.length>30)return errorJson('invalid_items','Le devis doit contenir de 1 à 30 produits.',400);
  const db=adminClient();const skuList:string[]=[...new Set<string>(items.map((x:any)=>String(x.sku??'')))];
  if(skuList.some(x=>!x||x.length>120))return errorJson('invalid_sku','Un produit du panier est invalide.',400);
  const {data:products,error}=await db.from('catalog_products').select('id,product_type,sku,name,currency,sale_price_minor,renewal_price_minor,transfer_price_minor,billing_period_months,periods_allowed,published,active,metadata,last_synced_at,stale_after').in('sku',skuList).eq('published',true).eq('active',true);
  if(error)throw error;
  const bySku=new Map((products??[]).map((p:any)=>[p.sku,p]));
  const lines:any[]=[];const privatePayloads:{lineIndex:number;payload:unknown}[]=[];let currency:string|null=null;let subtotal=0;
  for(const [lineIndex,requested] of items.entries()){
   const sku=String(requested.sku);const p:any=bySku.get(sku);
   if(!p)return errorJson('product_unavailable',`Le produit ${sku} n’est plus commercialisé.`,409);
   if(p.stale_after&&Date.parse(p.stale_after)<=Date.now())return errorJson('stale_catalog',`Le tarif de ${sku} doit être actualisé avant achat.`,409);
   if(currency&&currency!==p.currency)return errorJson('mixed_currency','Un panier ne peut contenir plusieurs devises.',400);currency=p.currency;
   const quantity=Number(requested.quantity??1);if(!Number.isInteger(quantity)||quantity<1||quantity>20)return errorJson('invalid_quantity','Quantité invalide.',400);
   const period=Number(requested.periodMonths??p.billing_period_months??1);
   if(p.periods_allowed?.length&&!p.periods_allowed.includes(period))return errorJson('invalid_period',`La durée demandée n’est pas disponible pour ${sku}.`,409);
   const fqdn=typeof requested.fqdn==='string'?requested.fqdn.trim().toLowerCase():null;
   if(p.product_type==='domain'){
    if(!fqdn||!domainOk(fqdn)||`.${fqdn.split('.').at(-1)}`!==p.sku)return errorJson('invalid_domain','Le nom de domaine ne correspond pas au produit choisi.',400);
    const field=Deno.env.get('DNA_SEARCH_FIELD')??'domainName';
    let check:any;
    if(requested.transfer===true){
      if(typeof requested.transferAuthCode!=='string'||!requested.transferAuthCode.trim()||requested.transferAuthCode.length>300)return errorJson('transfer_code_required','Le code EPP/Auth Code est requis pour lancer le transfert.',400);
      const domainField=Deno.env.get('DNA_TRANSFER_DOMAIN_FIELD')??Deno.env.get('DNA_DOMAIN_FIELD')??'domainName';const authField=Deno.env.get('DNA_TRANSFER_AUTH_FIELD')??'authCode';
      check=await dnaRequest(Deno.env.get('DNA_TRANSFER_CHECK_PATH')??'/domains/transfers/check','POST',{[domainField]:fqdn,[authField]:requested.transferAuthCode});
      if(!check.response.ok)return errorJson('transfer_check_failed','L’éligibilité du transfert n’a pas pu être confirmée.',503);
      const canTransfer=check.data?.eligible??check.data?.canTransfer??check.data?.data?.eligible;
      if(canTransfer!==true)return errorJson(canTransfer===false?'transfer_ineligible':'transfer_status_unknown',canTransfer===false?'Le fournisseur refuse le transfert pour le moment.':'Le fournisseur n’a pas confirmé l’éligibilité du transfert.',409);
    }else{
      check=await dnaRequest(Deno.env.get('DNA_SEARCH_PATH')??'/domains/search','POST',{[field]:fqdn});
      if(!check.response.ok)return errorJson('availability_check_failed','La disponibilité n’a pas pu être confirmée. Aucun paiement ou achat fournisseur n’a été lancé.',503);
      const available=findAvailability(check.data,fqdn);
      if(available!==true)return errorJson(available===false?'domain_unavailable':'availability_unknown',available===false?'Ce domaine vient d’être enregistré par un tiers.':'Le fournisseur n’a pas confirmé la disponibilité. Réessayez ou contactez le support.',409);
      const premium=check.data?.premium===true||check.data?.isPremium===true||check.data?.data?.premium===true;
      if(premium)return errorJson('premium_manual_review','Ce domaine est classé premium. Son prix doit être confirmé depuis le catalogue fournisseur avant paiement.',409);
    }
    const contacts=requested.domainContacts;
    if(!contacts||typeof contacts!=='object'||!requested.confirmAccurateDetails||!requested.registryDataConsent)return errorJson('domain_contact_required','Les quatre contacts du domaine et les consentements requis sont obligatoires.',400);
    for(const role of ['registrant','admin','tech','billing']){const c=contacts[role];if(!c||typeof c!=='object'||typeof c.name!=='string'||c.name.trim().length<2||typeof c.email!=='string'||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(c.email)||typeof c.phone!=='string'||c.phone.trim().length<6||typeof c.addressLine1!=='string'||c.addressLine1.trim().length<3||typeof c.city!=='string'||!c.city.trim()||typeof c.postalCode!=='string'||!c.postalCode.trim()||typeof c.countryCode!=='string'||!/^[A-Z]{2}$/.test(c.countryCode))return errorJson('invalid_domain_contact',`Le contact ${role} est incomplet ou invalide.`,400);}
    if(requested.transfer===true&&(!requested.transferAuthCode||typeof requested.transferAuthCode!=='string'||requested.transferAuthCode.length>300))return errorJson('transfer_code_required','Le code EPP/Auth Code est requis pour lancer le transfert.',400);
    privatePayloads.push({lineIndex,payload:{domainContacts:contacts,tldAttributes:requested.tldAttributes??{},confirmAccurateDetails:true,registryDataConsent:true,transferAuthCode:requested.transfer===true?requested.transferAuthCode:null}});
   }else if(p.product_type==='ssl'){
    const details=requested.serviceDetails;const csr=typeof details?.csr==='string'?details.csr.trim():'';
    if(!fqdn||!domainOk(fqdn)||!csr||csr.length>20000||!csr.includes('BEGIN CERTIFICATE REQUEST')||csr.includes('PRIVATE KEY'))return errorJson('invalid_ssl_setup','Un domaine valide et un CSR public valide sont requis. N’envoyez jamais une clé privée.',400);
    const csrField=Deno.env.get('DNA_SSL_CSR_FIELD')??'csr';const csrCheck=await dnaRequest(Deno.env.get('DNA_SSL_CHECK_CSR_PATH')??'/ssls/check-csr','POST',{[csrField]:csr});
    if(!csrCheck.response.ok)return errorJson('csr_invalid','Le fournisseur n’a pas validé le CSR. Vérifiez le contenu et réessayez.',422);
    privatePayloads.push({lineIndex,payload:{csr,domain:fqdn,validationMethod:details.validationMethod??'dns'}});
   }else if(p.product_type==='hosting'){
    if(!fqdn||!domainOk(fqdn))return errorJson('hosting_domain_required','Un nom de domaine valide doit être associé à cet hébergement.',400);
    privatePayloads.push({lineIndex,payload:{domain:fqdn}});
   }
   const unitPrice=p.product_type==='domain'&&requested.transfer===true?p.transfer_price_minor:p.sale_price_minor;
   if(unitPrice===null||unitPrice===undefined)return errorJson('price_unavailable',`Aucun prix de vente confirmé pour ${sku}.`,409);
   const lineTotal=Number(unitPrice)*quantity;if(!Number.isSafeInteger(lineTotal))return errorJson('price_invalid','Le tarif de ce produit est invalide.',409);
   subtotal+=lineTotal;
   lines.push({productId:p.id,sku:p.sku,productType:p.product_type,name:p.name,fqdn,quantity,periodMonths:period,unitPriceMinor:Number(unitPrice),renewalPriceMinor:p.renewal_price_minor,currency:p.currency,transfer:requested.transfer===true,metadata:p.metadata});
  }
  if(!Number.isSafeInteger(subtotal)||subtotal>9_000_000_000_000)return errorJson('total_invalid','Le montant total dépasse la limite autorisée.',400);
  const taxBps=Number(Deno.env.get('DEFAULT_TAX_BPS')??'0');if(!Number.isInteger(taxBps)||taxBps<0||taxBps>10000)return errorJson('tax_configuration_invalid','Configuration de taxes invalide.',503);
  const tax=Math.round(subtotal*taxBps/10000);const total=subtotal+tax;
  const {data:quote,error:quoteError}=await db.from('quotes').insert({user_id:user.id,currency:currency??'EUR',subtotal_minor:subtotal,tax_minor:tax,total_minor:total,lines,provider_catalog_version:new Date().toISOString(),expires_at:new Date(Date.now()+10*60_000).toISOString()}).select('id,currency,subtotal_minor,tax_minor,total_minor,lines,expires_at').single();
  if(quoteError)throw quoteError;
  try{for(const item of privatePayloads){const encrypted=await encryptPrivatePayload(item.payload);const {error:privateError}=await db.from('quote_private_payloads').insert({quote_id:quote.id,line_index:item.lineIndex,...encrypted});if(privateError)throw privateError;}}catch(error){await db.from('quotes').delete().eq('id',quote.id);throw error;}
  return json({quote,notice:taxBps===0?'Aucune règle fiscale n’est configurée. Ce devis ne doit pas être utilisé en production sans valider les taxes applicables.':undefined});
 }catch(error){return safeError(error);}
});
