-- Transactional order creation: quote consumption, order lines, provider reconciliation rows and audit event commit together.
create or replace function public.create_order_from_quote(p_quote_id uuid,p_user_id uuid,p_idempotency_key text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare q public.quotes%rowtype; o public.orders%rowtype; line jsonb; item public.order_items%rowtype; v_line_index integer;
begin
  if p_idempotency_key is null or length(p_idempotency_key)<16 or length(p_idempotency_key)>120 then raise exception 'invalid_idempotency_key'; end if;
  select * into o from public.orders where user_id=p_user_id and idempotency_key=p_idempotency_key;
  if found then return jsonb_build_object('order',to_jsonb(o),'reused',true); end if;
  select * into q from public.quotes where id=p_quote_id and user_id=p_user_id for update;
  if not found then raise exception 'quote_not_found'; end if;
  if q.accepted_at is not null then raise exception 'quote_already_used'; end if;
  if q.expires_at<=now() then raise exception 'quote_expired'; end if;
  update public.quotes set accepted_at=now() where id=q.id;
  insert into public.orders(user_id,organization_id,quote_id,idempotency_key,currency,subtotal_minor,tax_minor,total_minor,payment_status,fulfillment_status)
  values(p_user_id,q.organization_id,q.id,p_idempotency_key,q.currency,q.subtotal_minor,q.tax_minor,q.total_minor,'pending','awaiting_payment') returning * into o;
  for line,v_line_index in select value,(ordinality-1)::integer from jsonb_array_elements(q.lines) with ordinality as e(value,ordinality) loop
    insert into public.order_items(order_id,product_id,product_type,description,fqdn,period_months,quantity,unit_price_minor,renewal_price_minor,currency,price_snapshot)
    values(o.id,(line->>'productId')::uuid,line->>'productType',coalesce(line->>'name','Service'),nullif(line->>'fqdn',''),nullif(line->>'periodMonths','')::integer,(line->>'quantity')::integer,(line->>'unitPriceMinor')::bigint,nullif(line->>'renewalPriceMinor','')::bigint,line->>'currency',line)
    returning * into item;
    insert into public.order_item_costs(order_item_id,provider,provider_cost_minor,currency)
    select item.id,c.provider,c.provider_cost_minor,c.currency from public.provider_catalog_costs c where c.product_id=item.product_id;
    insert into public.order_private_payloads(order_item_id,ciphertext_b64,nonce_b64,key_version,retention_until)
    select item.id,qp.ciphertext_b64,qp.nonce_b64,qp.key_version,now()+interval '30 days' from public.quote_private_payloads qp
    where qp.quote_id=q.id and qp.line_index=v_line_index
    on conflict(order_item_id) do nothing;
    insert into public.provider_orders(order_item_id,provider,status,correlation_id)
    values(item.id,'dna','awaiting_payment',gen_random_uuid());
  end loop;
  insert into public.audit_logs(actor_id,action,resource_type,resource_id,result,redacted_metadata)
  values(p_user_id,'order.created_pending_payment','order',o.id::text,'success',jsonb_build_object('quoteId',q.id,'totalMinor',q.total_minor,'currency',q.currency));
  return jsonb_build_object('order',to_jsonb(o),'reused',false);
end;
$$;
revoke all on function public.create_order_from_quote(uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.create_order_from_quote(uuid,uuid,text) to service_role;
