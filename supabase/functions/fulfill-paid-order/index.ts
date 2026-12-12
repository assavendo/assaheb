import { adminClient, dnaRequest, errorJson, json, safeError } from '../_shared/platform.ts';
import { decryptPrivatePayload } from '../_shared/pii.ts';
const safeStatus=(data:any)=>String(data?.status??data?.Status??data?.data?.status??data?.result?.status??'unknown').toLowerCase();
const providerId=(data:any)=>String(data?.domainId??data?.serviceId??data?.orderId??data?.id??data?.data?.domainId??data?.data?.serviceId??data?.data?.orderId??'')||null;
function constantTime(a:string,b:string){if(a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}
async function reconcileHosting(db:any,job:any){
 const itemId=job.payload?.orderItemId;if(typeof itemId!=='string')throw new Error('reconcile_missing_order_item');
 const {data:item,error}=await db.from('order_items').select('id,order_id').eq('id',itemId).maybeSingle();if(error)throw error;if(!item)throw new Error('reconcile_order_item_not_found');
 const [{data:account},{data:po}]=await Promise.all([db.from('hosting_accounts').select('id,provider_service_id,status').eq('order_item_id',itemId).maybeSingle(),db.from('provider_orders').select('id,service_id').eq('order_item_id',itemId).maybeSingle()]);if(!account||!po||!account.provider_service_id)throw new Error('hosting_service_id_missing');
 const serviceField=Deno.env.get('DNA_HOSTING_STATUS_ID_FIELD')??'serviceId';const query=new URLSearchParams({[serviceField]:account.provider_service_id});const result=await dnaRequest(`${Deno.env.get('DNA_HOSTING_STATUS_PATH')??'/hostings/check-status'}?${query.toString()}`,'GET');if(!result.response.ok)throw new Error(`hosting_status_http_${result.response.status}`);
 const status=safeStatus(result.data);const active=['active','success','successful'].includes(status);const failed=['failed','error','deleted','suspended'].includes(status);const pending=['pending','processing','provisioning','queued','inprogress','in_progress'].includes(status);
 if(active){await db.from('hosting_accounts').update({status:'active',raw_status:status,updated_at:new Date().toISOString(),safe_metadata:{statusCheckedAt:new Date().toISOString()}}).eq('id',account.id);await db.from('order_items').update({fulfillment_status:'active'}).eq('id',itemId);await db.from('provider_orders').update({status:'active',raw_status:status,last_checked_at:new Date().toISOString()}).eq('id',po.id);}
 else if(pending&&job.attempts<8){const delay=Math.min(120,10*2**Math.max(0,job.attempts-1));await db.from('background_jobs').insert({queue:'fulfillment',task_type:'reconcile_hosting',idempotency_key:`hosting-reconcile:${itemId}:${job.attempts+1}`,payload:{orderItemId:itemId},run_after:new Date(Date.now()+delay*1000).toISOString(),status:'queued'});await db.from('hosting_accounts').update({status:'provisioning',raw_status:status,updated_at:new Date().toISOString()}).eq('id',account.id);}
 else{await db.from('hosting_accounts').update({status:failed?'failed':'manual_review',raw_status:status,updated_at:new Date().toISOString()}).eq('id',account.id);await db.from('order_items').update({fulfillment_status:failed?'failed':'manual_review'}).eq('id',itemId);await db.from('provider_orders').update({status:failed?'failed':'manual_review',raw_status:status,last_checked_at:new Date().toISOString()}).eq('id',po.id);}
 const {data:all}=await db.from('order_items').select('fulfillment_status').eq('order_id',item.order_id);const states=(all||[]).map((x:any)=>x.fulfillment_status);const summary=states.includes('manual_review')?'manual_review':states.includes('failed')?'failed':states.every((x:string)=>x==='active')?'active':states.includes('requires_action')?'requires_action':'provisioning';await db.from('orders').update({fulfillment_status:summary}).eq('id',item.order_id);
 const done=active||failed||(!pending)||job.attempts>=8;await db.rpc('finish_background_job',{p_job_id:job.id,p_status:'done',p_error_code:done&&!active?'provider_status_unresolved':null,p_safe_error:done&&!active?'État hébergement à rapprocher manuellement.':null});
 return {orderItemId:itemId,status:active?'active':failed?'failed':pending?'pending':'manual_review',nextPollSeconds:pending&&!active?Math.min(120,10*2**Math.max(0,job.attempts-1)):null};
}
async function reconcileDomain(db:any,job:any){
 const itemId=job.payload?.orderItemId;if(typeof itemId!=='string')throw new Error('reconcile_missing_order_item');
 const {data:item,error:itemError}=await db.from('order_items').select('id,order_id,fqdn,fulfillment_status').eq('id',itemId).maybeSingle();if(itemError)throw itemError;if(!item)throw new Error('reconcile_order_item_not_found');
 const [{data:domain},{data:providerOrder}]=await Promise.all([db.from('domains').select('id,fqdn,status,provider_domain_id').eq('order_item_id',itemId).maybeSingle(),db.from('provider_orders').select('id,status,service_id').eq('order_item_id',itemId).maybeSingle()]);
 if(!domain||!providerOrder)throw new Error('reconcile_provider_state_missing');
 const field=Deno.env.get('DNA_DOMAIN_FIELD')??'domainName';const query=new URLSearchParams({[field]:domain.fqdn});
 const result=await dnaRequest(`${Deno.env.get('DNA_DOMAIN_INFO_PATH')??'/domains/info'}?${query.toString()}`,'GET');
 if(!result.response.ok)throw new Error(`reconcile_provider_http_${result.response.status}`);
 const status=safeStatus(result.data);const active=['active','success','successful','registered','completed'].includes(status);const pending=['pending','processing','provisioning','queued','inprogress','in_progress'].includes(status);
 if(active){await db.from('domains').update({status:'active',raw_status:status,metadata:{reconciledAt:new Date().toISOString()}}).eq('id',domain.id);await db.from('order_items').update({fulfillment_status:'active'}).eq('id',itemId);await db.from('provider_orders').update({status:'active',raw_status:status,last_checked_at:new Date().toISOString()}).eq('id',providerOrder.id);await db.from('domain_events').insert({domain_id:domain.id,event_type:'provisioning.active',status:'active',summary:'Le fournisseur a confirmé le domaine actif',safe_metadata:{}});await db.from('notifications').insert({user_id:(await db.from('orders').select('user_id').eq('id',item.order_id).single()).data?.user_id,event_type:'domain.active',title:'Votre domaine est prêt',body:`${domain.fqdn} est maintenant actif.`,safe_metadata:{domainId:domain.id}});}
 else if(pending&&job.attempts<8){const delay=Math.min(120,10*2**Math.max(0,job.attempts-1));await db.from('background_jobs').insert({queue:'fulfillment',task_type:'reconcile_domain',idempotency_key:`domain-reconcile:${itemId}:${job.attempts+1}`,payload:{orderItemId:itemId},run_after:new Date(Date.now()+delay*1000).toISOString(),status:'queued'});await db.from('provider_orders').update({status:'provisioning',raw_status:status,last_checked_at:new Date().toISOString()}).eq('id',providerOrder.id);}
 else{await db.from('domains').update({status:'manual_review',raw_status:status,metadata:{reconciliationRequired:true}}).eq('id',domain.id);await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',itemId);await db.from('provider_orders').update({status:'manual_review',raw_status:status,last_checked_at:new Date().toISOString()}).eq('id',providerOrder.id);}
 const {data:all}=await db.from('order_items').select('fulfillment_status').eq('order_id',item.order_id);const states=(all||[]).map((x:any)=>x.fulfillment_status);const summary=states.includes('manual_review')?'manual_review':states.every((x:string)=>x==='active')?'active':states.includes('requires_action')?'requires_action':'provisioning';await db.from('orders').update({fulfillment_status:summary}).eq('id',item.order_id);
 const done=active||!pending||job.attempts>=8;await db.rpc('finish_background_job',{p_job_id:job.id,p_status:done?'done':'done',p_error_code:done&&!active?'provider_status_unresolved':null,p_safe_error:done&&!active?'Statut fournisseur à rapprocher manuellement.':null});
 return {orderItemId:itemId,status:active?'active':pending?'pending':'manual_review',nextPollSeconds:pending&&!active?Math.min(120,10*2**Math.max(0,job.attempts-1)):null};
}
Deno.serve(async(req)=>{
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 const secret=Deno.env.get('FULFILLMENT_WORKER_SECRET');if(!secret)return errorJson('worker_not_configured','Le worker de provisionnement n’est pas configuré.',503);
 const token=req.headers.get('x-assaheb-worker-token')??'';if(!constantTime(secret,token))return errorJson('unauthorized','Authentification du worker invalide.',401);
 try{
  const db=adminClient();const workerId=crypto.randomUUID();const {data:jobs,error:claimError}=await db.rpc('claim_background_job',{p_queue:'fulfillment',p_worker_id:workerId});
  if(claimError)throw claimError;const job=Array.isArray(jobs)?jobs[0]:jobs;
  if(!job)return json({claimed:false});
  if(job.task_type==='reconcile_domain'){const result=await reconcileDomain(db,job);return json({claimed:true,processed:true,reconciliation:result});}
  if(job.task_type==='reconcile_hosting'){const result=await reconcileHosting(db,job);return json({claimed:true,processed:true,reconciliation:result});}
  if(job.task_type!=='fulfill_paid_order'){await db.rpc('finish_background_job',{p_job_id:job.id,p_status:'dead',p_error_code:'unsupported_task_type',p_safe_error:'Type de tâche non pris en charge.'});return json({claimed:true,processed:false,reason:'unsupported_task_type'});}
  const orderId=job.payload?.orderId;if(typeof orderId!=='string'){
   await db.rpc('finish_background_job',{p_job_id:job.id,p_status:'dead',p_error_code:'invalid_job_payload',p_safe_error:'Commande manquante dans le job.'});return json({claimed:true,processed:false},200);
  }
  const {data:order,error:orderError}=await db.from('orders').select('id,user_id,payment_status,fulfillment_status').eq('id',orderId).maybeSingle();
  if(orderError)throw orderError;
  if(!order||order.payment_status!=='paid'){
   await db.rpc('finish_background_job',{p_job_id:job.id,p_status:'dead',p_error_code:'order_not_paid',p_safe_error:'Le job ne correspond pas à une commande payée.'});return json({claimed:true,processed:false,reason:'order_not_paid'});
  }
  const {data:items,error:itemError}=await db.from('order_items').select('id,product_id,product_type,description,fqdn,period_months,quantity,price_snapshot,fulfillment_status').eq('order_id',orderId);
  if(itemError)throw itemError;
  let manualReview=false,needsAction=false,provisioning=false,active=0;
  for(const item of items??[]){
   if(item.product_type==='domain'){
    const {data:privatePayload,error:privateError}=await db.from('order_private_payloads').select('ciphertext_b64,nonce_b64,key_version').eq('order_item_id',item.id).maybeSingle();
    if(privateError)throw privateError;
    if(!privatePayload){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    let privateData:any;
    try{privateData=await decryptPrivatePayload(privatePayload.ciphertext_b64,privatePayload.nonce_b64)}catch{manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    const transfer=privateData?.transferAuthCode!=null;
    const domainField=Deno.env.get('DNA_DOMAIN_FIELD')??'domainName';
    const periodField=Deno.env.get('DNA_REGISTRATION_PERIOD_FIELD')??'period';
    const contactsField=Deno.env.get('DNA_REGISTRATION_CONTACTS_FIELD')??'contacts';
    const attributesField=Deno.env.get('DNA_REGISTRATION_ATTRIBUTES_FIELD')??'attributes';
    const payload:Record<string,unknown>={[domainField]:item.fqdn,[periodField]:item.period_months??1,[contactsField]:privateData.domainContacts??{}};
    if(privateData.tldAttributes&&Object.keys(privateData.tldAttributes).length)payload[attributesField]=privateData.tldAttributes;
    if(transfer)payload[Deno.env.get('DNA_TRANSFER_AUTH_FIELD')??'authCode']=privateData.transferAuthCode;
    const {data:po}=await db.from('provider_orders').select('id,status').eq('order_item_id',item.id).maybeSingle();
    if(!po||po.status!=='awaiting_payment'){
      manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;
    }
    await db.from('orders').update({fulfillment_status:'submitting'}).eq('id',orderId);
    await db.from('provider_orders').update({status:'submitting',updated_at:new Date().toISOString()}).eq('id',po.id);
    const endpoint=transfer?(Deno.env.get('DNA_TRANSFER_PATH')??'/domains/transfer'):(Deno.env.get('DNA_REGISTER_WITH_CONTACTS_PATH')??'/domains/register-with-contacts');
    let result;
    try{result=await dnaRequest(endpoint,'POST',payload,crypto.randomUUID())}catch{
      await db.from('provider_orders').update({status:'manual_review',raw_status:'network_outcome_unknown',updated_at:new Date().toISOString()}).eq('id',po.id);
      await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);
      await db.from('domains').upsert({user_id:order.user_id,order_item_id:item.id,provider:'dna',fqdn:item.fqdn,tld:`.${item.fqdn.split('.').at(-1)}`,status:'manual_review',metadata:{reconciliationRequired:true}},{onConflict:'provider,fqdn'});
      manualReview=true;continue;
    }
    const data:any=result.data;const status=safeStatus(data);const okStatus=['active','success','successful','registered','completed','provisioning','pending','processing','queued'].includes(status);
    const ambiguous=result.response.status>=500||!okStatus||(result.response.status===202&&!providerId(data));
    const isActive=['active','success','successful','registered','completed'].includes(status)&&result.response.status<300;
    const recordStatus=ambiguous?'manual_review':isActive?'active':'provisioning';
    const traceId=String(data?.traceId??data?.TraceId??data?.data?.traceId??'')||null;
    const providerOrderId=providerId(data);
    await db.from('provider_orders').update({provider_order_id:providerOrderId,service_id:String(data?.serviceId??data?.data?.serviceId??'')||null,trace_id:traceId,status:ambiguous?'manual_review':isActive?'active':'provisioning',raw_status:status,response_summary:{httpStatus:result.response.status},last_checked_at:new Date().toISOString(),updated_at:new Date().toISOString()}).eq('id',po.id);
    const {error:domainSaveError}=await db.from('domains').upsert({user_id:order.user_id,order_item_id:item.id,provider:'dna',provider_domain_id:providerId(data),fqdn:item.fqdn,tld:`.${item.fqdn.split('.').at(-1)}`,status:recordStatus,raw_status:status,registered_at:isActive?new Date().toISOString():null,auto_renew:false,metadata:{correlationId:result.correlationId,orderItemId:item.id,contactPayloadOrderItemId:item.id,transfer}},{onConflict:'provider,fqdn'});
    if(domainSaveError){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    await db.from('order_items').update({fulfillment_status:recordStatus}).eq('id',item.id);
    await db.from('domain_events').insert({domain_id:(await db.from('domains').select('id').eq('provider','dna').eq('fqdn',item.fqdn).single()).data?.id,actor_id:null,event_type:transfer?'transfer.submitted':'registration.submitted',status:recordStatus,summary:transfer?'Transfert transmis au fournisseur':'Enregistrement transmis au fournisseur',safe_metadata:{correlationId:result.correlationId}});
    if(recordStatus==='provisioning')await db.from('background_jobs').insert({queue:'fulfillment',task_type:'reconcile_domain',idempotency_key:`domain-reconcile:${item.id}:1`,payload:{orderItemId:item.id},run_after:new Date(Date.now()+15000).toISOString(),status:'queued'});
    if(ambiguous)manualReview=true;else if(isActive)active++;else provisioning=true;
    if(privateData.transferAuthCode){await db.from('order_private_payloads').delete().eq('order_item_id',item.id);}
   }else if(item.product_type==='ssl'){
    const {data:privatePayload}=await db.from('order_private_payloads').select('ciphertext_b64,nonce_b64').eq('order_item_id',item.id).maybeSingle();
    if(!privatePayload){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    let setup:any;try{setup=await decryptPrivatePayload(privatePayload.ciphertext_b64,privatePayload.nonce_b64)}catch{manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    const {data:po}=await db.from('provider_orders').select('id,status').eq('order_item_id',item.id).maybeSingle();if(!po||po.status!=='awaiting_payment'){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    const {data:sslProduct}=await db.from('catalog_products').select('provider_product_id,sku,metadata').eq('id',item.product_id).maybeSingle();if(!sslProduct){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    await db.from('provider_orders').update({status:'submitting'}).eq('id',po.id);const sslPayload:Record<string,unknown>={[(Deno.env.get('DNA_SSL_PRODUCT_FIELD')??'productId')]:sslProduct.provider_product_id, [(Deno.env.get('DNA_SSL_CSR_FIELD')??'csr')]:setup.csr,[(Deno.env.get('DNA_SSL_DOMAIN_FIELD')??'domainName')]:setup.domain,[(Deno.env.get('DNA_SSL_VALIDATION_FIELD')??'validationMethod')]:setup.validationMethod};
    let sslResult;try{sslResult=await dnaRequest(Deno.env.get('DNA_SSL_INITIALIZE_PATH')??'/ssls/initialize','POST',sslPayload,crypto.randomUUID())}catch{manualReview=true;await db.from('provider_orders').update({status:'manual_review',raw_status:'network_outcome_unknown'}).eq('id',po.id);await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    const sslData:any=sslResult.data;const sslStatus=safeStatus(sslData);const sslId=String(sslData?.sslId??sslData?.certificateId??sslData?.id??sslData?.data?.sslId??sslData?.data?.certificateId??'')||null;const sslKnown=['pending','processing','initialized','active','issued','success','successful'].includes(sslStatus);const sslAmbiguous=sslResult.response.status>=500||!sslKnown||(sslResult.response.status===202&&!sslId);const certStatus=sslAmbiguous?'manual_review':['active','issued','success','successful'].includes(sslStatus)?'active':'pending';
    const {error:certError}=await db.from('ssl_certificates').insert({user_id:order.user_id,order_item_id:item.id,provider:'dna',provider_certificate_id:sslId,product_id:item.product_id,common_name:setup.domain,status:certStatus,raw_status:sslStatus,validation_method:setup.validationMethod,csr_public:setup.csr,metadata:{correlationId:sslResult.correlationId}});if(certError){manualReview=true;continue;}
    await db.from('provider_orders').update({provider_order_id:sslId,status:sslAmbiguous?'manual_review':certStatus,raw_status:sslStatus,trace_id:sslData?.traceId??sslData?.data?.traceId??null,response_summary:{httpStatus:sslResult.response.status}}).eq('id',po.id);await db.from('order_items').update({fulfillment_status:sslAmbiguous?'manual_review':certStatus==='active'?'active':'requires_action'}).eq('id',item.id);
    if(sslAmbiguous)manualReview=true;else if(certStatus==='active')active++;else needsAction=true;
   }else if(item.product_type==='hosting'){
    const {data:privatePayload}=await db.from('order_private_payloads').select('ciphertext_b64,nonce_b64').eq('order_item_id',item.id).maybeSingle();if(!privatePayload){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    let setup:any;try{setup=await decryptPrivatePayload(privatePayload.ciphertext_b64,privatePayload.nonce_b64)}catch{manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    const {data:po}=await db.from('provider_orders').select('id,status').eq('order_item_id',item.id).maybeSingle();if(!po||po.status!=='awaiting_payment'){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    const {data:hostingProduct}=await db.from('catalog_products').select('provider_product_id,sku,metadata').eq('id',item.product_id).maybeSingle();if(!hostingProduct){manualReview=true;await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    await db.from('provider_orders').update({status:'submitting'}).eq('id',po.id);const hostingPayload:Record<string,unknown>={[(Deno.env.get('DNA_HOSTING_PACKAGE_FIELD')??'packageId')]:hostingProduct.provider_product_id,[(Deno.env.get('DNA_HOSTING_DOMAIN_FIELD')??'domainName')]:setup.domain};
    let hostingResult;try{hostingResult=await dnaRequest(Deno.env.get('DNA_HOSTING_CREATE_PATH')??'/hostings/create','POST',hostingPayload,crypto.randomUUID())}catch{manualReview=true;await db.from('provider_orders').update({status:'manual_review',raw_status:'network_outcome_unknown'}).eq('id',po.id);await db.from('order_items').update({fulfillment_status:'manual_review'}).eq('id',item.id);continue;}
    const hostData:any=hostingResult.data;const hostStatus=safeStatus(hostData);const serviceId=String(hostData?.serviceId??hostData?.id??hostData?.data?.serviceId??'')||null;const hostKnown=['pending','processing','provisioning','active','success','successful'].includes(hostStatus);const hostAmbiguous=hostingResult.response.status>=500||!hostKnown||(hostingResult.response.status===202&&!serviceId);const hostActive=['active','success','successful'].includes(hostStatus)&&hostingResult.response.status<300;
    const {error:hostError}=await db.from('hosting_accounts').insert({user_id:order.user_id,order_item_id:item.id,provider:'dna',provider_service_id:serviceId,product_id:item.product_id,domain_name:setup.domain,status:hostAmbiguous?'manual_review':hostActive?'active':'provisioning',raw_status:hostStatus,safe_metadata:{correlationId:hostingResult.correlationId,panel:hostData?.panel??null}});if(hostError){manualReview=true;continue;}
    await db.from('provider_orders').update({provider_order_id:hostData?.orderId??null,service_id:serviceId,status:hostAmbiguous?'manual_review':hostActive?'active':'provisioning',raw_status:hostStatus,trace_id:hostData?.traceId??null,response_summary:{httpStatus:hostingResult.response.status}}).eq('id',po.id);await db.from('order_items').update({fulfillment_status:hostAmbiguous?'manual_review':hostActive?'active':'provisioning'}).eq('id',item.id);
    if(hostAmbiguous)manualReview=true;else if(hostActive)active++;else{provisioning=true;if(serviceId)await db.from('background_jobs').insert({queue:'fulfillment',task_type:'reconcile_hosting',idempotency_key:`hosting-reconcile:${item.id}:1`,payload:{orderItemId:item.id},run_after:new Date(Date.now()+15000).toISOString(),status:'queued'});}

   }else{
    await db.from('order_items').update({fulfillment_status:'requires_action'}).eq('id',item.id);needsAction=true;
   }
  }
  const finalStatus=manualReview?'manual_review':needsAction?'requires_action':provisioning?'provisioning':active>0?'active':'requires_action';
  await db.from('orders').update({fulfillment_status:finalStatus}).eq('id',orderId);
  await db.from('notifications').insert({user_id:order.user_id,event_type:`order.${finalStatus}`,title:finalStatus==='active'?'Votre service est prêt':'Mise à jour de votre commande',body:finalStatus==='manual_review'?'Une vérification est requise avant de poursuivre.':finalStatus==='requires_action'?'Des informations complémentaires sont nécessaires pour provisionner un service.':'Le fournisseur traite votre commande.',safe_metadata:{orderId}});
  await db.rpc('finish_background_job',{p_job_id:job.id,p_status:manualReview?'dead':'done',p_error_code:manualReview?'provider_outcome_unknown':null,p_safe_error:manualReview?'État fournisseur à rapprocher ; aucune nouvelle soumission automatique.':null});
  return json({claimed:true,processed:true,orderId,fulfillmentStatus:finalStatus});
 }catch(error){return safeError(error)}
});
