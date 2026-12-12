import { adminClient, authContext, errorJson, json, preflight, safeError } from '../_shared/platform.ts';
import { getPaymentAdapter } from '../_shared/payment-adapter.ts';
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const auth=await authContext(req);if(!auth)return errorJson('unauthorized','Authentification requise.',401);
  if(!auth.user.email_confirmed_at)return errorJson('email_verification_required','Vérifiez votre adresse e-mail avant le paiement.',403);
  const idem=req.headers.get('idempotency-key');if(!idem||idem.length<16||idem.length>120)return errorJson('idempotency_required','Clé d’idempotence requise.',400);
  const {orderId,successUrl,cancelUrl}=await req.json();if(typeof orderId!=='string'||!/^[-a-f0-9]{36}$/i.test(orderId))return errorJson('invalid_order','Commande invalide.',400);
  const publicOrigin=Deno.env.get('APP_ORIGIN');if(!publicOrigin)return errorJson('payment_not_configured','Origine de paiement non configurée côté serveur.',503);
  const safeReturn=(value:unknown)=>{if(typeof value!=='string')return null;try{const u=new URL(value);return u.origin===publicOrigin?u.toString():null}catch{return null}};
  const success=safeReturn(successUrl),cancel=safeReturn(cancelUrl);if(!success||!cancel)return errorJson('invalid_return_url','URL de retour non autorisée.',400);
  const provider=Deno.env.get('PAYMENT_ADAPTER')??'stripe';const adapter=getPaymentAdapter();const db=adminClient();
  const {data:order,error}=await db.from('orders').select('id,order_number,user_id,payment_status,fulfillment_status,total_minor,currency').eq('id',orderId).eq('user_id',auth.user.id).maybeSingle();
  if(error)throw error;if(!order)return errorJson('order_not_found','Commande introuvable.',404);
  if(order.payment_status==='paid')return errorJson('already_paid','Cette commande est déjà réglée.',409);
  if(order.payment_status!=='pending'||order.fulfillment_status!=='awaiting_payment')return errorJson('order_not_payable','Cette commande n’est pas payable.',409);
  const {data:existing}=await db.from('payments').select('id,status,hosted_checkout_url,provider_payment_id').eq('provider',provider).eq('idempotency_key',idem).maybeSingle();
  if(existing){if(existing.status!=='pending')return errorJson('payment_not_pending','La session de paiement n’est plus active.',409);return json({paymentId:existing.id,checkoutUrl:existing.hosted_checkout_url,reused:true});}
  const session=await adapter.createCheckout({orderId:order.id,orderNumber:order.order_number,amountMinor:order.total_minor,currency:order.currency,customerEmail:auth.user.email??'',idempotencyKey:idem,successUrl:success,cancelUrl:cancel});
  if(!session.checkoutUrl||new URL(session.checkoutUrl).protocol!=='https:'||!session.providerPaymentId)throw new Error('payment_adapter_invalid_session');
  const {data:payment,error:paymentError}=await db.from('payments').insert({order_id:order.id,provider,provider_payment_id:session.providerPaymentId,idempotency_key:idem,status:'pending',amount_minor:order.total_minor,currency:order.currency,hosted_checkout_url:session.checkoutUrl,safe_metadata:{expiresAt:session.expiresAt??null}}).select('id,status,hosted_checkout_url,provider_payment_id').single();
  if(paymentError){if(paymentError.code==='23505'){const {data:retry}=await db.from('payments').select('id,status,hosted_checkout_url').eq('provider',provider).eq('idempotency_key',idem).maybeSingle();if(retry)return json({paymentId:retry.id,checkoutUrl:retry.hosted_checkout_url,reused:true});}throw paymentError;}
  return json({paymentId:payment.id,checkoutUrl:payment.hosted_checkout_url,status:payment.status},201);
 }catch(error){return safeError(error);}
});
