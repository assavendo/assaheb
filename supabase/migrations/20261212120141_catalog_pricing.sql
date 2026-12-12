create or replace function public.admin_set_catalog_price(
  p_product_id uuid,p_actor_id uuid,p_sale_price_minor bigint,p_renewal_price_minor bigint,p_transfer_price_minor bigint,p_publish boolean
) returns jsonb language plpgsql security definer set search_path=public as $$
declare p public.catalog_products%rowtype; provider_cost bigint;
begin
  if p_sale_price_minor is null or p_sale_price_minor<1 then raise exception 'invalid_sale_price'; end if;
  select * into p from public.catalog_products where id=p_product_id for update;
  if not found then raise exception 'product_not_found'; end if;
  select provider_cost_minor into provider_cost from public.provider_catalog_costs where product_id=p.id;
  if p_publish and (provider_cost is null or p_sale_price_minor<provider_cost) then raise exception 'price_below_provider_cost'; end if;
  if p_publish and p.stale_after is not null and p.stale_after<=now() then raise exception 'catalog_stale'; end if;
  update public.catalog_products set sale_price_minor=p_sale_price_minor,renewal_price_minor=p_renewal_price_minor,transfer_price_minor=p_transfer_price_minor,published=p_publish where id=p.id;
  update public.price_versions set valid_until=now() where product_id=p.id and valid_until is null;
  insert into public.price_versions(product_id,group_key,currency,provider_cost_minor,sale_price_minor,renewal_price_minor,transfer_price_minor,source,created_by)
  values(p.id,'retail',p.currency,coalesce(provider_cost,0),p_sale_price_minor,p_renewal_price_minor,p_transfer_price_minor,'admin_published',p_actor_id);
  insert into public.audit_logs(actor_id,action,resource_type,resource_id,result,redacted_metadata)
  values(p_actor_id,case when p_publish then 'catalog.price_published' else 'catalog.price_updated_unpublished' end,'catalog_product',p.id::text,'success',jsonb_build_object('sku',p.sku,'currency',p.currency,'salePriceMinor',p_sale_price_minor,'renewalPriceMinor',p_renewal_price_minor,'published',p_publish));
  return jsonb_build_object('ok',true,'sku',p.sku,'published',p_publish,'currency',p.currency,'salePriceMinor',p_sale_price_minor,'renewalPriceMinor',p_renewal_price_minor,'transferPriceMinor',p_transfer_price_minor);
end; $$;
revoke all on function public.admin_set_catalog_price(uuid,uuid,bigint,bigint,bigint,boolean) from public,anon,authenticated;
grant execute on function public.admin_set_catalog_price(uuid,uuid,bigint,bigint,bigint,boolean) to service_role;
