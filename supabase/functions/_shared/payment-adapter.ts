export type CheckoutRequest={orderId:string,orderNumber:number,amountMinor:number,currency:string,customerEmail:string,idempotencyKey:string,successUrl:string,cancelUrl:string};
export type CheckoutSession={providerPaymentId:string,checkoutUrl:string,expiresAt?:string};
export type VerifiedPaymentEvent={eventId:string,eventType:string,providerPaymentId:string,status:'paid'|'failed'|'canceled'|'refunded'|'disputed',amountMinor:number,currency:string,orderId?:string};
export interface PaymentAdapter{
  createCheckout(input:CheckoutRequest):Promise<CheckoutSession>;
  verifyWebhook(rawBody:string,headers:Headers):Promise<VerifiedPaymentEvent|null>;
}
// Provider-specific schema/signature verification must live in a concrete adapter.
// Fail closed until a PSP and its signing scheme have been selected and tested.
export function getPaymentAdapter():PaymentAdapter{
  const name=Deno.env.get('PAYMENT_ADAPTER')??'unconfigured';
  if(name==='unconfigured')throw new Error('payment_adapter_not_configured');
  throw new Error(`payment_adapter_${name}_implementation_missing`);
}
