import { adminClient, authContext, dnaRequest, errorJson, json, preflight, safeError, sha256 } from '../_shared/platform.ts';

const ACTIONS:Record<string,{method:string,path:string,mutates:boolean,stepUp:boolean}>= {
 'info':{method:'GET',path:'/domains/info',mutates:false,stepUp:false},
 'renew-check':{method:'POST',path:'/domains/renew/check',mutates:false,stepUp:false},
 'renew':{method:'POST',path:'/domains/renew',mutates:true,stepUp:true},
 'renewal-mode':{method:'PUT',path:'/domains/renewal-mode',mutates:true,stepUp:true},
 'transfer-check':{method:'POST',path:'/domains/transfers/check',mutates:false,stepUp:false},
 'transfer':{method:'POST',path:'/domains/transfer',mutates:true,stepUp:true},
 'lock':{method:'POST',path:'/domains/lock',mutates:true,stepUp:true},
 'unlock':{method:'POST',path:'/domains/unlock',mutates:true,stepUp:true},
 'privacy-read':{method:'GET',path:'/domains/privacy',mutates:false,stepUp:false},
 'privacy-update':{method:'PUT',path:'/domains/privacy',mutates:true,stepUp:true},
 'auth-code':{method:'PUT',path:'/domains/auth',mutates:false,stepUp:true},
 'contacts-update':{method:'PUT',path:'/domains/contacts/update',mutates:true,stepUp:true},
 'nameservers-update':{method:'PUT',path:'/domains/dns/name-server',mutates:true,stepUp:true},
 'dnssec-read':{method:'GET',path:'/domains/dnssec',mutates:false,stepUp:false},
 'dnssec-update':{method:'POST',path:'/domains/dnssec',mutates:true,stepUp:true},
 'dnssec-disable':{method:'DELETE',path:'/domains/dnssec',mutates:true,stepUp:true},
 'dns-zone-read':{method:'GET',path:'/domains/zones',mutates:false,stepUp:false},
 'dns-zone-create':{method:'POST',path:'/domains/zones',mutates:true,stepUp:true},
 'dns-zone-update':{method:'PUT',path:'/domains/zones',mutates:true,stepUp:true},
 'dns-zone-delete':{method:'DELETE',path:'/domains/zones',mutates:true,stepUp:true},
 'restore':{method:'POST',path:'/domains/restore',mutates:true,stepUp:true},
 'contacts-update-handle':{method:'PUT',path:'/domains/contacts/update-with-handle',mutates:true,stepUp:true},
 'dns-records-read':{method:'GET',path:Deno.env.get('DNA_DNS_RECORDS_PATH')??'/domains/zones',mutates:false,stepUp:false},
 'dns-record-add':{method:'POST',path:Deno.env.get('DNA_DNS_RECORDS_PATH')??'/domains/zones',mutates:true,stepUp:true},
 'dns-record-replace':{method:'PUT',path:Deno.env.get('DNA_DNS_RECORDS_PATH')??'/domains/zones',mutates:true,stepUp:true},
 'dns-record-delete':{method:'DELETE',path:Deno.env.get('DNA_DNS_RECORDS_PATH')??'/domains/zones',mutates:true,stepUp:true},
 'forward-read':{method:'GET',path:'/domains/forwards',mutates:false,stepUp:false},
 'forward-create':{method:'POST',path:'/domains/forwards',mutates:true,stepUp:true},
 'forward-delete':{method:'DELETE',path:'/domains/forwards',mutates:true,stepUp:true},
 'glue-create':{method:'POST',path:Deno.env.get('DNA_GLUE_RECORDS_PATH')??'/domains/name-servers/hosts',mutates:true,stepUp:true},
 'glue-update':{method:'PUT',path:Deno.env.get('DNA_GLUE_RECORDS_PATH')??'/domains/name-servers/hosts',mutates:true,stepUp:true},
 'glue-delete':{method:'DELETE',path:Deno.env.get('DNA_GLUE_RECORDS_PATH')??'/domains/name-servers/hosts',mutates:true,stepUp:true},
};
const secretKeys=new Set(['x-api-key','apikey','password','privatekey','private_key','secret','token','accesstoken','authorization','__reseller']);
function redact(value:any):any{
 if(Array.isArray(value))return value.map(redact);
 if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).filter(([k])=>!secretKeys.has(k.toLowerCase().replace(/[-_]/g,''))).map(([k,v])=>[k,redact(v)]));
 if(typeof value==='string'&&value.length>10000)return value.slice(0,10000);
 return value;
}
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const auth=await authContext(req);if(!auth)return errorJson('unauthorized','Authentification requise.',401);
  const body=await req.json();const {domainId,action,payload={}}=body;
  const spec=ACTIONS[String(action)];if(!spec)return errorJson('unsupported_action','Action de domaine non prise en charge.',400);
  if(typeof domainId!=='string'||!/^[-a-f0-9]{36}$/i.test(domainId)||!payload||typeof payload!=='object'||Array.isArray(payload)||JSON.stringify(payload).length>30000)return errorJson('invalid_request','Requête invalide.',400);
  if(Object.keys(payload).some(k=>secretKeys.has(k.toLowerCase().replace(/[-_]/g,''))))return errorJson('sensitive_input_rejected','Ce champ ne peut pas être transmis.',400);
  if(spec.stepUp&&auth.claims.aal!=='aal2')return errorJson('mfa_required','Confirmez votre identité avec la MFA avant cette action.',403);
  const db=adminClient();const {data:domain,error}=await db.from('domains').select('id,user_id,organization_id,fqdn,status,provider,provider_domain_id').eq('id',domainId).maybeSingle();
  if(error)throw error;if(!domain)return errorJson('not_found','Domaine introuvable.',404);
  let authorized=domain.user_id===auth.user.id;
  if(!authorized&&domain.organization_id){const {data:membership}=await db.from('organization_members').select('role,permissions,accepted_at').eq('organization_id',domain.organization_id).eq('user_id',auth.user.id).maybeSingle();if(membership?.accepted_at){authorized=['owner','admin','domains','dns'].includes(membership.role)||membership.permissions?.some((p:string)=>['domains:read','domains:manage','dns:manage'].includes(p));}}
  if(!authorized)return errorJson('forbidden','Vous n’avez pas l’autorisation de gérer ce domaine.',403);
  const correlationId=crypto.randomUUID();let opId:string|undefined;let idem=req.headers.get('idempotency-key');
  if(spec.mutates){
    if(!idem||idem.length<16||idem.length>120)return errorJson('idempotency_required','Une clé d’idempotence est obligatoire pour cette action.',400);
    const requestHash=await sha256(JSON.stringify({action,domainId,payload}));
    const {data:op,error:opError}=await db.from('provider_operations').insert({provider:'dna',user_id:auth.user.id,entity_type:'domain',entity_id:domain.id,operation:String(action),idempotency_key:idem,request_hash:requestHash,status:'queued',correlation_id:correlationId}).select('id').single();
    if(opError?.code==='23505'){
      const {data:existing}=await db.from('provider_operations').select('id,status,safe_result,safe_error_code,correlation_id,request_hash').eq('user_id',auth.user.id).eq('idempotency_key',idem).maybeSingle();
      if(existing?.request_hash!==requestHash)return errorJson('idempotency_conflict','Cette clé a déjà été utilisée pour une autre action.',409);
      return json({operation:existing?.status??'manual_review',result:existing?.safe_result??null,errorCode:existing?.safe_error_code??null,correlationId:existing?.correlation_id,replayed:true},existing?.status==='succeeded'?200:202);
    }
    if(opError)throw opError;opId=op.id;
  }
  const domainField=Deno.env.get('DNA_DOMAIN_FIELD')??'domainName';
  const data={...(payload as Record<string,unknown>),[domainField]:domain.fqdn};
  let path=spec.path;
  if(spec.method==='GET'&&['info','privacy-read','dnssec-read','dns-zone-read'].includes(String(action))){const url=new URLSearchParams({[domainField]:domain.fqdn});path+=`?${url.toString()}`;}
  let upstream;
  try{upstream=await dnaRequest(path,spec.method,spec.method==='GET'?undefined:data,correlationId)}catch(error){
    if(opId)await db.from('provider_operations').update({status:'manual_review',safe_error_code:'provider_timeout_or_network_unknown',updated_at:new Date().toISOString()}).eq('id',opId);
    await db.from('audit_logs').insert({actor_id:auth.user.id,action:`domain.${action}`,resource_type:'domain',resource_id:domain.id,result:'manual_review',correlation_id:correlationId,redacted_metadata:{reason:'provider_timeout_or_network_unknown'}});
    return json({error:{code:'provider_outcome_unknown',message:'La réponse fournisseur est ambiguë. Ne relancez pas l’opération ; elle doit être rapprochée par le support.'},correlationId},202);
  }
  const safeResult=redact(upstream.data);
  if(!upstream.response.ok){
    const ambiguous=upstream.response.status>=500||upstream.response.status===202;
    if(opId)await db.from('provider_operations').update({status:ambiguous?'manual_review':'failed',safe_error_code:ambiguous?'provider_outcome_unknown':`provider_http_${upstream.response.status}`,updated_at:new Date().toISOString()}).eq('id',opId);
    await db.from('audit_logs').insert({actor_id:auth.user.id,action:`domain.${action}`,resource_type:'domain',resource_id:domain.id,result:ambiguous?'manual_review':'failed',correlation_id:correlationId,redacted_metadata:{providerHttpStatus:upstream.response.status}});
    return json({error:{code:ambiguous?'provider_outcome_unknown':'provider_rejected',message:ambiguous?'L’état de l’opération doit être vérifié avant toute nouvelle tentative.':'Le fournisseur a refusé l’opération. Vérifiez les informations et réessayez si nécessaire.'},correlationId},ambiguous?202:422);
  }
  if(opId)await db.from('provider_operations').update({status:upstream.response.status===202?'manual_review':'succeeded',provider_trace_id:(upstream.data as any)?.traceId??null,safe_result:action==='auth-code'?{available:true}:safeResult,updated_at:new Date().toISOString()}).eq('id',opId);
  const domainPatch:Record<string,unknown>={};
  if(action==='lock')domainPatch.registrar_lock=true;if(action==='unlock')domainPatch.registrar_lock=false;
  if(action==='privacy-update'&&typeof (payload as any).enabled==='boolean')domainPatch.whois_privacy=(payload as any).enabled;
  if(action==='nameservers-update'&&Array.isArray((payload as any).nameServers))domainPatch.nameservers=(payload as any).nameServers;
  if(Object.keys(domainPatch).length)await db.from('domains').update(domainPatch).eq('id',domain.id);
  await db.from('domain_events').insert({domain_id:domain.id,actor_id:auth.user.id,event_type:String(action),status:upstream.response.status===202?'pending':'success',summary:`Action ${action} transmise au fournisseur`,safe_metadata:{correlationId}});
  await db.from('audit_logs').insert({actor_id:auth.user.id,action:`domain.${action}`,resource_type:'domain',resource_id:domain.id,result:upstream.response.status===202?'pending':'success',correlation_id:correlationId,redacted_metadata:{}});
  return json({status:upstream.response.status===202?'pending':'success',result:safeResult,correlationId},upstream.response.status===202?202:200,{'Cache-Control':'no-store, private'});
 }catch(error){return safeError(error);}
});
