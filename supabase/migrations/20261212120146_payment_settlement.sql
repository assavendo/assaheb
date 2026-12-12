-- Called only by the payment Edge Function after its selected PSP adapter verifies the webhook signature/replay window.
create or replace function public.apply_verified_payment_event(
  p_payment_id uuid,p_provider text,p_event_id text,p_event_type text,p_status text,p_amount_minor bigint,p_currency char(3)
) returns jsonb language plpgsql security definer set search_path=public as $$
declare p public.payments%rowtype; o public.orders%rowtype; event_row uuid;
begin
  if p_status not in ('paid','failed','canceled','refunded','disputed') then raise exception 'invalid_payment_status'; end if;
  select * into p from public.payments where id=p_payment_id and provider=p_provider for update;
  if not found then raise exception 'payment_not_found'; end if;
  insert into public.payment_events(provider,event_id,event_type,payment_id,verified)
  values(p_provider,p_event_id,p_event_type,p.id,true) on conflict(provider,event_id) do nothing returning id into event_row;
  if event_row is null then return jsonb_build_object('duplicate',true,'status',p.status); end if;
  if p.amount_minor<>p_amount_minor or p.currency<>p_currency then
    update public.payments set status='manual_review',safe_metadata=safe_metadata||jsonb_build_object('amountMismatch',true) where id=p.id;
    update public.payment_events set processed_at=now() where id=event_row;
    insert into public.audit_logs(action,resource_type,resource_id,result,redacted_metadata)
    values('payment.amount_mismatch','payment',p.id::text,'manual_review',jsonb_build_object('eventId',p_event_id));
    return jsonb_build_object('manualReview',true,'reason','amount_or_currency_mismatch');
  end if;
  update public.payments set status=p_status,updated_at=now() where id=p.id;
  select * into o from public.orders where id=p.order_id for update;
  if p_status='paid' then
    if o.total_minor<>p_amount_minor or o.currency<>p_currency then
      update public.payments set status='manual_review' where id=p.id;
      update public.payment_events set processed_at=now() where id=event_row;
      return jsonb_build_object('manualReview',true,'reason','order_total_mismatch');
    end if;
    update public.orders set payment_status='paid',fulfillment_status='paid',paid_at=now() where id=o.id;
    insert into public.background_jobs(queue,task_type,idempotency_key,payload,status)
    values('fulfillment','fulfill_paid_order','fulfill:'||o.id::text,jsonb_build_object('orderId',o.id),'queued') on conflict(idempotency_key) do nothing;
  elsif p_status='failed' then update public.orders set payment_status='failed' where id=o.id;
  elsif p_status='canceled' then update public.orders set payment_status='canceled',fulfillment_status='canceled' where id=o.id;
  elsif p_status='refunded' then update public.orders set payment_status='refunded',fulfillment_status='refunded' where id=o.id;
  elsif p_status='disputed' then update public.orders set payment_status='disputed' where id=o.id;
  end if;
  update public.payment_events set processed_at=now() where id=event_row;
  insert into public.audit_logs(actor_id,action,resource_type,resource_id,result,redacted_metadata)
  values(o.user_id,'payment.'||p_status,'payment',p.id::text,'success',jsonb_build_object('orderId',o.id,'eventId',p_event_id,'amountMinor',p_amount_minor,'currency',p_currency));
  return jsonb_build_object('duplicate',false,'paymentStatus',p_status,'orderId',o.id,'fulfillmentQueued',p_status='paid');
end; $$;
revoke all on function public.apply_verified_payment_event(uuid,text,text,text,text,bigint,char) from public,anon,authenticated;
grant execute on function public.apply_verified_payment_event(uuid,text,text,text,text,bigint,char) to service_role;
