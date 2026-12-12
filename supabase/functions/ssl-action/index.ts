import { adminClient, authContext, dnaRequest, errorJson, json, preflight, safeError, sha256 } from '../_shared/platform.ts';
const OPS:Record<string,{method:string,path:string,mutates:boolean,critical:boolean,fields:string[]}>= {
 'status':{method:'PUT',path:'/ssls/check-status',mutates:false,critical:false,fields:[]},
 'approvers':{method:'GET',path:'/ssls/approvers',mutates:false,critical:false,fields:[]},
 'configure':{method:'PUT',path:'/ssls/configure',mutates:true,critical:false,fields:['approvers','validationMethod','validationEmail','domain','csr']},
 'issue':{method:'POST',path:'/ssls/issue',mutates:true,critical:false,fields:['validationMethod','validationEmail','domain']},
 'certificate':{method:'GET',path:'/ssls/certificate',mutates:false,critical:false,fields:[]},
 'certificate-content':{method:'GET',path:'/ssls/certificate-content',mutates:false,critical:false,fields:[]},
 'reissue':{method:'POST',path:'/ssls/reissue',mutates:true,critical:true,fields:['csr','validationMethod','validationEmail','domain']},
 'renew':{method:'POST',path:'/ssls/renew',mutates:true,critical:true,fields:['period','validationMethod','validationEmail','domain']},
 'revoke':{method:'DELETE',path:'/ssls/revoke',mutates:true,critical:true,fields:['reason']},
};
function redact(value:any):any{if(Array.isArray(value))return value.map(redact);if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).filter(([k])=>!['xapikey','apikey','password','passwordhash','privatekey','secret','clientsecret','token','accesstoken','refreshtoken','authorization','reseller','authcode','eppcode'].includes(k.toLowerCase().replace(/[-_]/g,''))).map(([k,v])=>[k,redact(v)]));return value;}
function containsPrivateKey(value:any):boolean{if(typeof value==='string')return /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i.test(value);if(Array.isArray(value))return value.some(containsPrivateKey);if(value&&typeof value==='object')return Object.entries(value).some(([key,item])=>key.toLowerCase().replace(/[-_]/g,'').includes('privatekey')||containsPrivateKey(item));return false;}
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const auth=await authContext(req);if(!auth)return errorJson('unauthorized','Authentification requise.',401);
  const {certificateId,action,payload={}}=await req.json();const spec=OPS[String(action)];if(!spec)return errorJson('unsupported_action','Action SSL non prise en charge.',400);
  if(typeof certificateId!=='string'||!/^[-a-f0-9]{36}$/i.test(certificateId)||!payload||typeof payload!=='object'||Array.isArray(payload)||JSON.stringify(payload).length>20000)return errorJson('invalid_request','Requête invalide.',400);
  if(Object.keys(payload).some((key)=>!spec.fields.includes(key)))return errorJson('unsupported_payload_field','Un champ fourni n’est pas autorisé pour cette action.',400);
  if(spec.critical&&auth.claims.aal!=='aal2')return errorJson('mfa_required','La MFA est obligatoire pour cette action SSL sensible.',403);
  if(containsPrivateKey(payload))return errorJson('private_key_rejected','Ne transmettez jamais de clé privée.',400);
  if(payload.csr!==undefined&&(typeof payload.csr!=='string'||payload.csr.length>20000||!payload.csr.includes('BEGIN CERTIFICATE REQUEST')))return errorJson('invalid_csr','Un CSR public valide est requis.',400);
  const db=adminClient();const {data:certificate,error}=await db.from('ssl_certificates').select('id,user_id,organization_id,provider_certificate_id,common_name,status,metadata').eq('id',certificateId).maybeSingle();if(error)throw error;if(!certificate)return errorJson('not_found','Certificat introuvable.',404);
  let authorized=certificate.user_id===auth.user.id;if(!authorized&&certificate.organization_id){const {data:m}=await db.from('organization_members').select('role,permissions,accepted_at').eq('organization_id',certificate.organization_id).eq('user_id',auth.user.id).maybeSingle();authorized=!!m?.accepted_at&&(['owner','admin','ssl'].includes(m.role)||m.permissions?.includes('ssl:manage'));}if(!authorized)return errorJson('forbidden','Accès refusé.',403);
  const providerId=certificate.provider_certificate_id;if(!providerId)return errorJson('provider_id_missing','Le certificat est encore en préparation. Contactez le support si le statut ne progresse pas.',409);
  const idem=req.headers.get('idempotency-key');let operationId:string|null=null;const correlationId=crypto.randomUUID();
  if(spec.mutates){
   if(!idem||idem.length<16||idem.length>120)return errorJson('idempotency_required','Une clé d’idempotence est obligatoire.',400);
   const hash=await sha256(JSON.stringify({certificateId,action,payload}));const {data:op,error:opError}=await db.from('provider_operations').insert({provider:'dna',user_id:auth.user.id,entity_type:'ssl_certificate',entity_id:certificate.id,operation:String(action),idempotency_key:idem,request_hash:hash,status:'queued',correlation_id:correlationId}).select('id').single();
   if(opError?.code==='23505'){const {data:old}=await db.from('provider_operations').select('request_hash,status,safe_result,correlation_id').eq('user_id',auth.user.id).eq('idempotency_key',idem).maybeSingle();if(old?.request_hash!==hash)return errorJson('idempotency_conflict','Cette clé a déjà été utilisée pour une autre action.',409);return json({status:old?.status,result:old?.safe_result,replayed:true,correlationId:old?.correlation_id},old?.status==='succeeded'?200:202)}
   if(opError)throw opError;operationId=op.id;
  }
  const sslIdField=Deno.env.get('DNA_SSL_ID_FIELD')??'sslId';const data={...(payload as Record<string,unknown>),[sslIdField]:providerId};const path=spec.method==='GET'?`${spec.path}?${new URLSearchParams({[sslIdField]:providerId}).toString()}`:spec.path;
  let result;try{result=await dnaRequest(path,spec.method,spec.method==='GET'?undefined:data,correlationId)}catch{if(operationId)await db.from('provider_operations').update({status:'manual_review',safe_error_code:'provider_outcome_unknown'}).eq('id',operationId);await db.from('audit_logs').insert({actor_id:auth.user.id,action:`ssl.${action}`,resource_type:'ssl_certificate',resource_id:certificate.id,result:'manual_review',correlation_id:correlationId,redacted_metadata:{reason:'provider_timeout_or_network_unknown'}});return json({error:{code:'provider_outcome_unknown',message:'Le résultat doit être rapproché avant une nouvelle tentative.'},correlationId},202);}
  if(!result.response.ok){const ambiguous=result.response.status>=500||result.response.status===202;if(operationId)await db.from('provider_operations').update({status:ambiguous?'manual_review':'failed',safe_error_code:ambiguous?'provider_outcome_unknown':`provider_http_${result.response.status}`}).eq('id',operationId);await db.from('audit_logs').insert({actor_id:auth.user.id,action:`ssl.${action}`,resource_type:'ssl_certificate',resource_id:certificate.id,result:ambiguous?'manual_review':'failed',correlation_id:correlationId,redacted_metadata:{providerHttpStatus:result.response.status}});return json({error:{code:ambiguous?'provider_outcome_unknown':'provider_rejected',message:ambiguous?'Le résultat doit être rapproché avant une nouvelle tentative.':'Le fournisseur a refusé cette action. Vérifiez la configuration.'},correlationId},ambiguous?202:422);}
  const safe=redact(result.data);if(operationId)await db.from('provider_operations').update({status:result.response.status===202?'manual_review':'succeeded',safe_result:action==='revoke'?{accepted:true}:safe,provider_trace_id:(result.data as any)?.traceId??null}).eq('id',operationId);
  const status=String((result.data as any)?.status??(result.data as any)?.data?.status??'');const certPatch:any={};if(status)certPatch.raw_status=status;if(action==='revoke')certPatch.status='revocation_pending';else if(action==='reissue'||action==='renew')certPatch.status='pending';else if(['active','issued','success','successful'].includes(status.toLowerCase()))certPatch.status='active';
  if(Object.keys(certPatch).length)await db.from('ssl_certificates').update(certPatch).eq('id',certificate.id);
  await db.from('audit_logs').insert({actor_id:auth.user.id,action:`ssl.${action}`,resource_type:'ssl_certificate',resource_id:certificate.id,result:result.response.status===202?'pending':'success',correlation_id:correlationId,redacted_metadata:{}});
  return json({status:result.response.status===202?'pending':'success',result:safe,correlationId},result.response.status===202?202:200,{'Cache-Control':'no-store, private'});
 }catch(error){return safeError(error)}
});
