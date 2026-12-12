import { adminClient, errorJson, json, safeError } from '../_shared/platform.ts';
import { getPaymentAdapter } from '../_shared/payment-adapter.ts';
Deno.serve(async(req)=>{
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const provider=Deno.env.get('PAYMENT_ADAPTER')??'stripe';const adapter=getPaymentAdapter();
  const length=Number(req.headers.get('content-length')??0);if(length>1_000_000)return errorJson('payload_too_large','Notification trop volumineuse.',413);
  const raw=await req.text();if(raw.length>1_000_000)return errorJson('payload_too_large','Notification trop volumineuse.',413);
  const verification=await adapter.verifyWebhook(raw,req.headers);
  if(!verification)return errorJson('invalid_signature','Signature de notification invalide.',401);
  if(verification.kind==='ignored')return json({received:true,ignored:true,eventType:verification.eventType});
  const event=verification.payment;
  if(!event.eventId||!event.providerPaymentId||!Number.isSafeInteger(event.amountMinor)||event.amountMinor<0)return errorJson('invalid_event','Notification de paiement invalide.',400);
  const db=adminClient();const {data:payment,error}=await db.from('payments').select('id,order_id,amount_minor,currency').eq('provider',provider).eq('provider_payment_id',event.providerPaymentId).maybeSingle();
  if(error)throw error;if(!payment)return errorJson('payment_not_found','Référence de paiement inconnue.',404);
  if(event.orderId&&event.orderId!==payment.order_id)return errorJson('payment_order_mismatch','La référence de commande Stripe ne correspond pas au paiement.',400);
  const {data:applied,error:applyError}=await db.rpc('apply_verified_payment_event',{p_payment_id:payment.id,p_provider:provider,p_event_id:event.eventId,p_event_type:event.eventType,p_status:event.status,p_amount_minor:event.amountMinor,p_currency:event.currency});
  if(applyError)throw applyError;
  return json({received:true,result:applied});
 }catch(error){return safeError(error);}
});
