export type CheckoutRequest={orderId:string,orderNumber:number,amountMinor:number,currency:string,customerEmail:string,idempotencyKey:string,successUrl:string,cancelUrl:string};
export type CheckoutSession={providerPaymentId:string,checkoutUrl:string,expiresAt?:string};
export type VerifiedPaymentEvent={eventId:string,eventType:string,providerPaymentId:string,status:'paid'|'failed'|'canceled'|'refunded'|'disputed',amountMinor:number,currency:string,orderId?:string};
export type WebhookVerificationResult=
  | {kind:'verified';payment:VerifiedPaymentEvent}
  | {kind:'ignored';eventId:string;eventType:string};
export interface PaymentAdapter{
  createCheckout(input:CheckoutRequest):Promise<CheckoutSession>;
  verifyWebhook(rawBody:string,headers:Headers):Promise<WebhookVerificationResult|null>;
}

function requiredSecret(name:string){const value=Deno.env.get(name)?.trim();if(!value)throw new Error(`${name.toLowerCase()}_not_configured`);return value;}
function constantTimeEqual(a:string,b:string){if(a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}
function hex(bytes:ArrayBuffer){return [...new Uint8Array(bytes)].map(value=>value.toString(16).padStart(2,'0')).join('');}

export async function verifyStripeSignature(rawBody:string,signatureHeader:string,secret:string,nowSeconds=Math.floor(Date.now()/1000),toleranceSeconds=300){
  const fields=signatureHeader.split(',').map(value=>value.trim().split('='));
  const timestamp=fields.find(([name])=>name==='t')?.[1];
  const signatures=fields.filter(([name])=>name==='v1').map(([,value])=>value).filter((value):value is string=>!!value);
  if(!timestamp||!/^\d{1,12}$/.test(timestamp)||!signatures.length)return false;
  const timestampNumber=Number(timestamp);
  if(!Number.isSafeInteger(timestampNumber)||Math.abs(nowSeconds-timestampNumber)>toleranceSeconds)return false;
  const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const expected=hex(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(`${timestamp}.${rawBody}`)));
  return signatures.some(signature=>/^[\da-f]{64}$/i.test(signature)&&constantTimeEqual(signature.toLowerCase(),expected));
}

export function parseStripeEvent(value:unknown):WebhookVerificationResult|null{
  if(!value||typeof value!=='object')return null;
  const event=value as Record<string,any>;
  if(typeof event.id!=='string'||typeof event.type!=='string')return null;
  const object=event.data?.object;
  if(!object||typeof object!=='object')return {kind:'ignored',eventId:event.id,eventType:event.type};
  if(!['checkout.session.completed','checkout.session.async_payment_succeeded','checkout.session.async_payment_failed','checkout.session.expired'].includes(event.type))return {kind:'ignored',eventId:event.id,eventType:event.type};
  if(typeof object.id!=='string'||!object.id.startsWith('cs_'))return null;
  if(object.mode!=='payment'||!Number.isSafeInteger(object.amount_total)||object.amount_total<0||typeof object.currency!=='string')return null;
  let status:VerifiedPaymentEvent['status'];
  if(event.type==='checkout.session.expired')status='canceled';
  else if(event.type==='checkout.session.async_payment_failed')status='failed';
  else if(event.type==='checkout.session.async_payment_succeeded')status='paid';
  else if(event.type==='checkout.session.completed'&&object.payment_status==='paid')status='paid';
  else return {kind:'ignored',eventId:event.id,eventType:event.type}; // e.g. delayed payment still processing
  return {kind:'verified',payment:{
    eventId:event.id,
    eventType:event.type,
    providerPaymentId:object.id,
    status,
    amountMinor:object.amount_total,
    currency:object.currency.toUpperCase(),
    ...(typeof object.client_reference_id==='string'?{orderId:object.client_reference_id}:{}),
  }};
}

export function getPaymentAdapter():PaymentAdapter{
  const name=Deno.env.get('PAYMENT_ADAPTER')??'stripe';
  if(name!=='stripe')throw new Error(`payment_adapter_${name}_implementation_missing`);
  return {
    async createCheckout(input){
      const secret=requiredSecret('STRIPE_SECRET_KEY');
      if(!Number.isSafeInteger(input.amountMinor)||input.amountMinor<=0)throw new Error('stripe_invalid_amount');
      if(!/^[a-z]{3}$/i.test(input.currency))throw new Error('stripe_invalid_currency');
      const body=new URLSearchParams();
      body.set('mode','payment');
      body.set('success_url',input.successUrl);
      body.set('cancel_url',input.cancelUrl);
      body.set('client_reference_id',input.orderId);
      body.set('line_items[0][quantity]','1');
      body.set('line_items[0][price_data][currency]',input.currency.toLowerCase());
      body.set('line_items[0][price_data][unit_amount]',String(input.amountMinor));
      body.set('line_items[0][price_data][product_data][name]',`Assaheb — commande OR-${String(input.orderNumber).padStart(4,'0')}`);
      body.set('metadata[order_id]',input.orderId);
      body.set('metadata[order_number]',String(input.orderNumber));
      body.set('payment_intent_data[metadata][order_id]',input.orderId);
      if(input.customerEmail)body.set('customer_email',input.customerEmail);
      const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),15_000);
      try{
        const response=await fetch('https://api.stripe.com/v1/checkout/sessions',{method:'POST',signal:controller.signal,headers:{Authorization:`Bearer ${secret}`,'Content-Type':'application/x-www-form-urlencoded','Idempotency-Key':input.idempotencyKey},body});
        const payload=await response.json().catch(()=>null) as Record<string,any>|null;
        if(!response.ok){const code=payload?.error?.code;console.error('stripe_checkout_rejected',{status:response.status,code});throw new Error('stripe_checkout_failed');}
        if(typeof payload?.id!=='string'||typeof payload?.url!=='string'||!payload.url.startsWith('https://checkout.stripe.com/'))throw new Error('stripe_checkout_invalid_response');
        return {providerPaymentId:payload.id,checkoutUrl:payload.url,...(Number.isSafeInteger(payload.expires_at)?{expiresAt:new Date(payload.expires_at*1000).toISOString()}:{})};
      }finally{clearTimeout(timer);}
    },
    async verifyWebhook(rawBody,headers){
      const secret=requiredSecret('STRIPE_WEBHOOK_SECRET');
      const signature=headers.get('stripe-signature');if(!signature)return null;
      const tolerance=Number(Deno.env.get('STRIPE_WEBHOOK_TOLERANCE_SECONDS')??'300');
      if(!Number.isSafeInteger(tolerance)||tolerance<60||tolerance>600)throw new Error('stripe_invalid_webhook_tolerance');
      if(!await verifyStripeSignature(rawBody,signature,secret,Math.floor(Date.now()/1000),tolerance))return null;
      let event:unknown;try{event=JSON.parse(rawBody)}catch{return null;}
      return parseStripeEvent(event);
    },
  };
}
