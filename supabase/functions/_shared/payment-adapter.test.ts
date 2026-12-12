import { parseStripeEvent, verifyStripeSignature } from './payment-adapter.ts';

function assert(condition:unknown,message:string){if(!condition)throw new Error(message);}
async function sign(secret:string,timestamp:number,body:string){
  const key=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(`${timestamp}.${body}`));
  return [...new Uint8Array(digest)].map(value=>value.toString(16).padStart(2,'0')).join('');
}
Deno.test('Stripe signature accepts a valid timestamped HMAC',async()=>{
  const body='{"id":"evt_test","type":"checkout.session.completed"}';const timestamp=2_000_000_000;const signature=await sign('whsec_test',timestamp,body);
  assert(await verifyStripeSignature(body,`t=${timestamp},v1=${signature}`,'whsec_test',timestamp),'expected a valid Stripe signature');
});
Deno.test('Stripe signature rejects tampering and stale timestamps',async()=>{
  const body='{"id":"evt_test","type":"checkout.session.completed"}';const timestamp=2_000_000_000;const signature=await sign('whsec_test',timestamp,body);
  assert(!await verifyStripeSignature(`${body} `,`t=${timestamp},v1=${signature}`,'whsec_test',timestamp),'modified body must not verify');
  assert(!await verifyStripeSignature(body,`t=${timestamp},v1=${signature}`,'whsec_test',timestamp+301),'stale signature must not verify');
});
Deno.test('Stripe paid Checkout event maps session, exact amount and currency',()=>{
  const result=parseStripeEvent({id:'evt_123',type:'checkout.session.completed',data:{object:{id:'cs_test_123',mode:'payment',payment_status:'paid',amount_total:1490,currency:'eur',client_reference_id:'order-uuid'}}});
  assert(result?.kind==='verified','paid checkout should verify');
  if(result?.kind==='verified'){
    assert(result.payment.status==='paid','payment must map to paid');
    assert(result.payment.providerPaymentId==='cs_test_123','session is the stable lookup id');
    assert(result.payment.amountMinor===1490&&result.payment.currency==='EUR','amount/currency must be normalized');
    assert(result.payment.orderId==='order-uuid','order reference should be preserved');
  }
});
Deno.test('Stripe unrelated and still-processing events are acknowledged without settling',()=>{
  const other=parseStripeEvent({id:'evt_other',type:'customer.created',data:{object:{id:'cus_123'}}});
  const unpaid=parseStripeEvent({id:'evt_pending',type:'checkout.session.completed',data:{object:{id:'cs_test_456',mode:'payment',payment_status:'unpaid',amount_total:200,currency:'usd'}}});
  assert(other?.kind==='ignored','unrelated event must be ignored');
  assert(unpaid?.kind==='ignored','unpaid async checkout must not settle');
});
