-- Assaheb platform core schema. Apply only after reviewing this migration in your Supabase project.
-- Money is stored as integer minor units; all provider secrets stay in Edge Function secrets.
create extension if not exists pgcrypto;

create or replace function public.set_updated_at()
returns trigger language plpgsql set search_path = public as $$
begin new.updated_at = now(); return new; end; $$;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  full_name text,
  phone text,
  locale text not null default 'fr',
  timezone text not null default 'UTC',
  role text not null default 'customer' check (role in ('customer','partner','support','finance','operations','admin','super_admin')),
  status text not null default 'active' check (status in ('active','pending','suspended','closed')),
  mfa_enrolled_at timestamptz,
  email_verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- A customer cannot promote themselves by updating their profile row.
create or replace function public.protect_profile_privileges()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and auth.uid() = old.id and (new.role is distinct from old.role or new.status is distinct from old.status or new.mfa_enrolled_at is distinct from old.mfa_enrolled_at) then
    raise exception 'Protected profile attributes require a privileged server action';
  end if;
  if auth.uid() is not null and auth.uid() = old.id and new.email is distinct from old.email then
    raise exception 'Change e-mail through the verified Supabase Auth flow';
  end if;
  return new;
end; $$;
drop trigger if exists protect_profile_privileges on public.profiles;
create trigger protect_profile_privileges before update on public.profiles for each row execute function public.protect_profile_privileges();

create table if not exists public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  kind text not null default 'business' check (kind in ('business','agency','reseller')),
  status text not null default 'pending' check (status in ('pending','active','suspended','closed')),
  country_code char(2),
  billing_profile jsonb not null default '{}'::jsonb,
  settings jsonb not null default '{}'::jsonb,
  created_by uuid not null references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.organization_members (
  organization_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  role text not null default 'member' check (role in ('owner','admin','billing','domains','dns','hosting','ssl','support','viewer')),
  permissions text[] not null default '{}',
  invited_by uuid references public.profiles(id),
  accepted_at timestamptz,
  created_at timestamptz not null default now(),
  primary key (organization_id,user_id)
);
create table if not exists public.organization_invites (
  id uuid primary key default gen_random_uuid(), organization_id uuid not null references public.organizations(id) on delete cascade,
  invited_email text not null, role text not null, permissions text[] not null default '{}',
  invite_token_hash text not null unique, invited_by uuid not null references public.profiles(id),
  status text not null default 'pending' check(status in ('pending','accepted','revoked','expired')),
  expires_at timestamptz not null, accepted_by uuid references public.profiles(id), accepted_at timestamptz,
  created_at timestamptz not null default now()
);

create or replace function public.is_platform_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.profiles p where p.id = auth.uid() and p.role in ('admin','super_admin'));
$$;
create or replace function public.is_platform_staff()
returns boolean language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.profiles p where p.id=auth.uid() and p.status='active' and p.role in ('support','finance','operations','admin','super_admin'));
$$;
create or replace function public.is_org_member(target_org uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.organization_members m where m.organization_id=target_org and m.user_id=auth.uid() and m.accepted_at is not null);
$$;
create or replace function public.has_org_permission(target_org uuid, allowed text[])
returns boolean language sql stable security definer set search_path = public as $$
  select public.is_platform_admin() or exists(
    select 1 from public.organization_members m where m.organization_id=target_org and m.user_id=auth.uid() and m.accepted_at is not null
    and (m.role in ('owner','admin') or m.role = any(allowed) or m.permissions && allowed)
  );
$$;

create or replace function public.bootstrap_organization_owner()
returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into public.organization_members(organization_id,user_id,role,accepted_at) values(new.id,new.created_by,'owner',now()) on conflict do nothing;
  return new;
end; $$;
drop trigger if exists organization_owner_on_create on public.organizations;
create trigger organization_owner_on_create after insert on public.organizations for each row execute function public.bootstrap_organization_owner();
create or replace function public.protect_org_owner_membership()
returns trigger language plpgsql security definer set search_path=public as $$
begin
  if auth.uid() is not null and current_user not in ('postgres','service_role') then
    if tg_op='DELETE' and old.role='owner' then raise exception 'Owner transfer must use a privileged audited operation'; end if;
    if tg_op='UPDATE' and old.role='owner' and new.role<>'owner' then raise exception 'Owner transfer must use a privileged audited operation'; end if;
    if tg_op='INSERT' and new.role='owner' and not exists(select 1 from public.organization_members m where m.organization_id=new.organization_id and m.user_id=auth.uid() and m.role='owner') then raise exception 'Only a privileged audited operation may assign ownership'; end if;
  end if;
  if tg_op='DELETE' then return old; else return new; end if;
end; $$;
drop trigger if exists protect_org_owner_membership on public.organization_members;
create trigger protect_org_owner_membership before insert or update or delete on public.organization_members for each row execute function public.protect_org_owner_membership();

create table if not exists public.contacts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.profiles(id) on delete cascade,
  organization_id uuid references public.organizations(id) on delete cascade,
  label text,
  contact_type text not null default 'individual' check (contact_type in ('individual','company')),
  legal_name text,
  email text not null,
  phone text,
  address_line1 text,
  address_line2 text,
  city text,
  region text,
  postal_code text,
  country_code char(2),
  provider_handle text,
  encrypted_fields jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check ((user_id is not null) <> (organization_id is not null))
);

-- Unified, provider-synchronized catalogue. Never seed commercial prices as real DNA prices.
create table if not exists public.catalog_products (
  id uuid primary key default gen_random_uuid(),
  product_type text not null check (product_type in ('domain','ssl','hosting','addon','email')),
  provider text not null default 'dna',
  provider_product_id text,
  sku text not null,
  name text not null,
  description text,
  currency char(3) not null,
  sale_price_minor bigint,
  renewal_price_minor bigint,
  transfer_price_minor bigint,
  billing_period_months integer,
  periods_allowed integer[] not null default '{}',
  published boolean not null default false,
  active boolean not null default true,
  requires_manual_fulfillment boolean not null default false,
  metadata jsonb not null default '{}'::jsonb,
  last_synced_at timestamptz,
  stale_after timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(provider,sku)
);
create table if not exists public.provider_catalog_costs (
  product_id uuid primary key references public.catalog_products(id) on delete cascade,
  provider text not null, provider_cost_minor bigint not null, currency char(3) not null,
  captured_at timestamptz not null default now(), safe_metadata jsonb not null default '{}'::jsonb
);
create table if not exists public.price_versions (
  id uuid primary key default gen_random_uuid(),
  product_id uuid not null references public.catalog_products(id),
  group_key text not null default 'retail',
  currency char(3) not null,
  provider_cost_minor bigint not null,
  sale_price_minor bigint not null,
  renewal_price_minor bigint,
  transfer_price_minor bigint,
  tax_code text,
  valid_from timestamptz not null default now(),
  valid_until timestamptz,
  source text not null default 'catalog_sync',
  created_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);
create index if not exists price_versions_current_idx on public.price_versions(product_id,group_key,valid_from desc) where valid_until is null;
create table if not exists public.price_rules (
  id uuid primary key default gen_random_uuid(), name text not null, scope_type text not null check(scope_type in ('product','tld','ssl_brand','hosting_plan','customer_group','partner_tier')),
  scope_value text not null, group_key text not null default 'retail', rule_type text not null check(rule_type in ('markup_bps','fixed_price')),
  markup_bps integer, fixed_price_minor bigint, minimum_sale_minor bigint, currency char(3),
  enabled boolean not null default true, valid_from timestamptz not null default now(), valid_until timestamptz,
  created_by uuid references public.profiles(id), created_at timestamptz not null default now()
);
create table if not exists public.catalog_sync_runs (
  id uuid primary key default gen_random_uuid(), provider text not null,
  product_type text not null, status text not null check(status in ('running','success','partial','failed')),
  started_at timestamptz not null default now(), finished_at timestamptz,
  added_count integer not null default 0, updated_count integer not null default 0,
  error_summary text, metadata jsonb not null default '{}'::jsonb
);

create table if not exists public.carts (
  id uuid primary key default gen_random_uuid(), user_id uuid references public.profiles(id) on delete cascade,
  organization_id uuid references public.organizations(id) on delete cascade,
  currency char(3) not null default 'EUR', status text not null default 'open' check(status in ('open','quoted','converted','abandoned')),
  expires_at timestamptz, created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
  check(user_id is not null or organization_id is not null)
);
create table if not exists public.cart_items (
  id uuid primary key default gen_random_uuid(), cart_id uuid not null references public.carts(id) on delete cascade,
  product_id uuid references public.catalog_products(id), item_type text not null,
  fqdn text, quantity integer not null default 1 check(quantity > 0 and quantity <= 100),
  period_months integer, options jsonb not null default '{}'::jsonb,
  price_snapshot jsonb not null default '{}'::jsonb, created_at timestamptz not null default now(),
  unique(cart_id,product_id,fqdn)
);
create table if not exists public.quotes (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id),
  organization_id uuid references public.organizations(id), currency char(3) not null,
  subtotal_minor bigint not null check(subtotal_minor >= 0), tax_minor bigint not null default 0 check(tax_minor >= 0), total_minor bigint not null check(total_minor >= 0),
  lines jsonb not null, provider_catalog_version text, expires_at timestamptz not null,
  accepted_at timestamptz, created_at timestamptz not null default now()
);

create table if not exists public.quote_private_payloads (
  id uuid primary key default gen_random_uuid(), quote_id uuid not null references public.quotes(id) on delete cascade,
  line_index integer not null, ciphertext_b64 text not null, nonce_b64 text not null, key_version text not null,
  created_at timestamptz not null default now(), unique(quote_id,line_index)
);
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(), order_number bigint generated always as identity unique,
  user_id uuid not null references public.profiles(id), organization_id uuid references public.organizations(id), quote_id uuid references public.quotes(id),
  idempotency_key text not null, currency char(3) not null, subtotal_minor bigint not null, tax_minor bigint not null default 0, total_minor bigint not null,
  payment_status text not null default 'pending' check(payment_status in ('pending','authorized','paid','failed','canceled','refunded','partially_refunded','disputed')),
  fulfillment_status text not null default 'awaiting_payment' check(fulfillment_status in ('awaiting_payment','paid','submitting','provisioning','active','requires_action','failed','manual_review','canceled','refunded')),
  customer_note text, billing_snapshot jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now(), paid_at timestamptz,
  unique(user_id,idempotency_key)
);
create table if not exists public.order_items (
  id uuid primary key default gen_random_uuid(), order_id uuid not null references public.orders(id) on delete cascade,
  product_id uuid references public.catalog_products(id), product_type text not null, description text not null,
  fqdn text, period_months integer, quantity integer not null default 1,
  unit_price_minor bigint not null, renewal_price_minor bigint, currency char(3) not null,
  price_snapshot jsonb not null default '{}'::jsonb,
  fulfillment_status text not null default 'pending', created_at timestamptz not null default now()
);
create table if not exists public.order_private_payloads (
  order_item_id uuid primary key references public.order_items(id) on delete cascade,
  ciphertext_b64 text not null, nonce_b64 text not null, key_version text not null,
  created_at timestamptz not null default now(), retention_until timestamptz
);
create table if not exists public.order_item_costs (
  order_item_id uuid primary key references public.order_items(id) on delete cascade,
  provider text not null, provider_cost_minor bigint not null, currency char(3) not null,
  captured_at timestamptz not null default now(),
  safe_metadata jsonb not null default '{}'::jsonb
);
create table if not exists public.provider_operations (
  id uuid primary key default gen_random_uuid(), provider text not null default 'dna', user_id uuid not null references public.profiles(id),
  entity_type text not null, entity_id uuid not null, operation text not null, idempotency_key text not null, request_hash text not null,
  status text not null default 'queued' check(status in ('queued','succeeded','failed','manual_review')),
  provider_trace_id text, correlation_id uuid not null default gen_random_uuid(), safe_result jsonb not null default '{}'::jsonb,
  safe_error_code text, created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
  unique(user_id,idempotency_key), unique(correlation_id)
);
create table if not exists public.provider_orders (
  id uuid primary key default gen_random_uuid(), order_item_id uuid not null references public.order_items(id), provider text not null,
  provider_order_id text, service_id text, trace_id text, correlation_id uuid not null default gen_random_uuid(),
  status text not null default 'queued', raw_status text, request_hash text, response_summary jsonb not null default '{}'::jsonb,
  last_checked_at timestamptz, created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
  unique(provider,provider_order_id), unique(correlation_id)
);

create table if not exists public.domains (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id), organization_id uuid references public.organizations(id),
  order_item_id uuid references public.order_items(id), provider text not null default 'dna', provider_domain_id text,
  fqdn text not null, tld text not null, status text not null default 'pending', raw_status text,
  registered_at timestamptz, expires_at timestamptz, renews_at timestamptz, grace_until timestamptz,
  auto_renew boolean not null default false, registrar_lock boolean, whois_privacy boolean, dnssec_enabled boolean,
  nameservers jsonb not null default '[]'::jsonb, contacts jsonb not null default '{}'::jsonb,
  metadata jsonb not null default '{}'::jsonb, created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
  unique(provider,fqdn)
);
create table if not exists public.domain_events (
  id uuid primary key default gen_random_uuid(), domain_id uuid not null references public.domains(id) on delete cascade,
  actor_id uuid references public.profiles(id), event_type text not null, status text not null,
  summary text not null, safe_metadata jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);
create table if not exists public.dns_zones (
  id uuid primary key default gen_random_uuid(), domain_id uuid not null unique references public.domains(id) on delete cascade,
  provider_zone_id text, status text not null default 'unknown', serial text, last_synced_at timestamptz,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.dns_records (
  id uuid primary key default gen_random_uuid(), zone_id uuid not null references public.dns_zones(id) on delete cascade,
  provider_record_id text, record_type text not null check(record_type in ('A','AAAA','CNAME','MX','TXT','SRV','CAA','NS','PTR','TLSA')),
  host text not null, value text not null, ttl integer not null default 3600 check(ttl between 60 and 86400), priority integer,
  group_key text, created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.dns_snapshots (
  id uuid primary key default gen_random_uuid(), zone_id uuid not null references public.dns_zones(id) on delete cascade,
  actor_id uuid references public.profiles(id), records jsonb not null, reason text, created_at timestamptz not null default now()
);

create table if not exists public.ssl_certificates (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id), organization_id uuid references public.organizations(id),
  order_item_id uuid references public.order_items(id), provider text not null default 'dna', provider_certificate_id text,
  product_id uuid references public.catalog_products(id), common_name text not null, sans text[] not null default '{}', validation_method text,
  status text not null default 'pending', raw_status text, issued_at timestamptz, expires_at timestamptz,
  csr_public text, approvers jsonb not null default '[]'::jsonb, metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.hosting_accounts (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id), organization_id uuid references public.organizations(id),
  order_item_id uuid references public.order_items(id), provider text not null default 'dna', provider_service_id text,
  product_id uuid references public.catalog_products(id), domain_name text, platform text, panel text,
  status text not null default 'provisioning', raw_status text, started_at timestamptz, expires_at timestamptz,
  panel_url text, safe_metadata jsonb not null default '{}'::jsonb, secret_vault_ref text,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);

create table if not exists public.domain_contacts (
  domain_id uuid not null references public.domains(id) on delete cascade,
  contact_id uuid not null references public.contacts(id),
  contact_role text not null check(contact_role in ('registrant','admin','tech','billing')),
  provider_handle text,
  created_at timestamptz not null default now(),
  primary key(domain_id,contact_role)
);
create table if not exists public.domain_transfers (
  id uuid primary key default gen_random_uuid(), domain_id uuid references public.domains(id), order_item_id uuid references public.order_items(id),
  user_id uuid not null references public.profiles(id), fqdn text not null, status text not null default 'pending', raw_status text,
  auth_code_ciphertext text, provider_transfer_id text, last_checked_at timestamptz,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.nameserver_hosts (
  id uuid primary key default gen_random_uuid(), domain_id uuid not null references public.domains(id) on delete cascade,
  hostname text not null, addresses inet[] not null default '{}', provider_host_id text, created_at timestamptz not null default now(),
  unique(domain_id,hostname)
);
create table if not exists public.dnssec_records (
  id uuid primary key default gen_random_uuid(), domain_id uuid not null references public.domains(id) on delete cascade,
  key_tag integer, algorithm integer, digest_type integer, digest text, status text not null default 'pending',
  provider_record_id text, created_at timestamptz not null default now()
);
create table if not exists public.domain_documents (
  id uuid primary key default gen_random_uuid(), domain_id uuid not null references public.domains(id) on delete cascade,
  storage_path text not null, original_name text not null, mime_type text not null, size_bytes bigint not null check(size_bytes between 1 and 10485760),
  scan_status text not null default 'pending' check(scan_status in ('pending','clean','infected','rejected')),
  retention_until timestamptz, created_at timestamptz not null default now()
);
create table if not exists public.ssl_validation_checks (
  id uuid primary key default gen_random_uuid(), certificate_id uuid not null references public.ssl_certificates(id) on delete cascade,
  method text not null, status text not null default 'pending', instructions jsonb not null default '{}'::jsonb,
  checked_at timestamptz, created_at timestamptz not null default now()
);
create table if not exists public.hosting_migrations (
  id uuid primary key default gen_random_uuid(), hosting_account_id uuid references public.hosting_accounts(id),
  user_id uuid not null references public.profiles(id), source_panel text, estimated_size_bytes bigint,
  status text not null default 'requested', maintenance_window timestamptz, assigned_to uuid references public.profiles(id),
  checklist jsonb not null default '{}'::jsonb, created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.notification_preferences (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  email_enabled boolean not null default true, portal_enabled boolean not null default true,
  sms_enabled boolean not null default false, marketing_enabled boolean not null default false,
  timezone text not null default 'UTC', updated_at timestamptz not null default now()
);
create table if not exists public.abuse_reports (
  id uuid primary key default gen_random_uuid(), reporter_id uuid references public.profiles(id), fqdn text, category text not null,
  description text not null, status text not null default 'open', assigned_to uuid references public.profiles(id),
  created_at timestamptz not null default now(), resolved_at timestamptz
);

create table if not exists public.payments (
  id uuid primary key default gen_random_uuid(), order_id uuid not null references public.orders(id), provider text not null,
  provider_payment_id text, idempotency_key text not null, status text not null default 'pending', amount_minor bigint not null,
  currency char(3) not null, hosted_checkout_url text, safe_metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now(), unique(provider,idempotency_key), unique(provider,provider_payment_id)
);
create table if not exists public.payment_events (
  id uuid primary key default gen_random_uuid(), provider text not null, event_id text not null, event_type text not null,
  payment_id uuid references public.payments(id), verified boolean not null default false,
  received_at timestamptz not null default now(), processed_at timestamptz, unique(provider,event_id)
);
create table if not exists public.invoices (
  id uuid primary key default gen_random_uuid(), invoice_number text unique, order_id uuid references public.orders(id),
  user_id uuid not null references public.profiles(id), organization_id uuid references public.organizations(id),
  status text not null default 'draft', currency char(3) not null, subtotal_minor bigint not null, tax_minor bigint not null, total_minor bigint not null,
  billing_snapshot jsonb not null, issued_at timestamptz, due_at timestamptz, document_path text,
  created_at timestamptz not null default now()
);
create table if not exists public.refunds (
  id uuid primary key default gen_random_uuid(), payment_id uuid not null references public.payments(id), amount_minor bigint not null,
  reason text not null, status text not null default 'pending', initiated_by uuid references public.profiles(id), approved_by uuid references public.profiles(id),
  provider_refund_id text, created_at timestamptz not null default now(), processed_at timestamptz
);

create table if not exists public.partners (
  id uuid primary key default gen_random_uuid(), organization_id uuid not null unique references public.organizations(id),
  status text not null default 'pending', tier text, contract_version text, approved_by uuid references public.profiles(id), approved_at timestamptz,
  credit_limit_minor bigint not null default 0, created_at timestamptz not null default now()
);
create table if not exists public.partner_ledger (
  id uuid primary key default gen_random_uuid(), partner_id uuid not null references public.partners(id), order_id uuid references public.orders(id),
  entry_type text not null, amount_minor bigint not null, currency char(3) not null, immutable_snapshot jsonb not null,
  created_at timestamptz not null default now()
);
create table if not exists public.tickets (
  id uuid primary key default gen_random_uuid(), ticket_number bigint generated always as identity unique,
  user_id uuid not null references public.profiles(id), organization_id uuid references public.organizations(id),
  category text not null, subject text not null, priority text not null default 'normal' check(priority in ('low','normal','high','critical')),
  status text not null default 'open' check(status in ('open','waiting_customer','waiting_staff','resolved','closed')),
  assigned_to uuid references public.profiles(id), created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.ticket_messages (
  id uuid primary key default gen_random_uuid(), ticket_id uuid not null references public.tickets(id) on delete cascade,
  author_id uuid not null references public.profiles(id), body text not null, internal_note boolean not null default false,
  attachment_paths text[] not null default '{}', created_at timestamptz not null default now()
);
create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(), user_id uuid not null references public.profiles(id) on delete cascade,
  organization_id uuid references public.organizations(id), channel text not null default 'portal', event_type text not null,
  title text not null, body text not null, read_at timestamptz, safe_metadata jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);
create table if not exists public.notification_deliveries (
  id uuid primary key default gen_random_uuid(), notification_id uuid references public.notifications(id) on delete set null,
  template_key text not null, channel text not null, recipient_hash text, status text not null default 'queued',
  attempt_count integer not null default 0, provider_message_id text, safe_error text, created_at timestamptz not null default now(), sent_at timestamptz
);

create table if not exists public.audit_logs (
  id bigint generated always as identity primary key, actor_id uuid references public.profiles(id), organization_id uuid references public.organizations(id),
  action text not null, resource_type text not null, resource_id text, result text not null default 'success',
  correlation_id uuid, ip_hash text, user_agent_summary text, redacted_metadata jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);
create table if not exists public.background_jobs (
  id uuid primary key default gen_random_uuid(), queue text not null, task_type text not null, idempotency_key text not null unique,
  payload jsonb not null default '{}'::jsonb, status text not null default 'queued' check(status in ('queued','running','retry','done','dead')),
  attempts integer not null default 0, max_attempts integer not null default 8, run_after timestamptz not null default now(),
  locked_at timestamptz, last_error_code text, safe_error text, created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.feature_flags (
  key text primary key, enabled boolean not null default false, public_value jsonb not null default '{}'::jsonb,
  updated_by uuid references public.profiles(id), updated_at timestamptz not null default now()
);
create table if not exists public.rate_limits (
  bucket_key text primary key, window_started_at timestamptz not null, hits integer not null default 0,
  expires_at timestamptz not null
);
create or replace function public.consume_rate_limit(p_bucket_key text,p_limit integer,p_window_seconds integer)
returns boolean language plpgsql security definer set search_path = public as $$
declare allowed boolean;
begin
  insert into public.rate_limits(bucket_key,window_started_at,hits,expires_at)
  values(p_bucket_key,now(),1,now()+make_interval(secs=>p_window_seconds))
  on conflict(bucket_key) do update set
    window_started_at=case when rate_limits.window_started_at+make_interval(secs=>p_window_seconds)<=now() then now() else rate_limits.window_started_at end,
    hits=case when rate_limits.window_started_at+make_interval(secs=>p_window_seconds)<=now() then 1 else rate_limits.hits+1 end,
    expires_at=now()+make_interval(secs=>p_window_seconds)
  returning hits<=p_limit into allowed;
  return allowed;
end; $$;
revoke all on function public.consume_rate_limit(text,integer,integer) from public, anon, authenticated;

-- Basic account bootstrap. Role is always customer regardless of user-supplied metadata.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id,email,full_name,locale)
  values(new.id,new.email,coalesce(new.raw_user_meta_data->>'full_name',''),coalesce(new.raw_user_meta_data->>'locale','fr'))
  on conflict(id) do update set email=excluded.email;
  return new;
end; $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();

-- RLS: all data access defaults to deny. Service-role Edge Functions are used for provider/payment writes.
do $$ declare t text; begin
  foreach t in array array['profiles','organizations','organization_members','organization_invites','contacts','catalog_products','provider_catalog_costs','price_versions','price_rules','catalog_sync_runs','carts','cart_items','quotes','quote_private_payloads','orders','order_items','order_private_payloads','order_item_costs','provider_orders','provider_operations','domains','domain_events','dns_zones','dns_records','dns_snapshots','ssl_certificates','hosting_accounts','payments','payment_events','invoices','refunds','partners','partner_ledger','tickets','ticket_messages','notifications','audit_logs','background_jobs','feature_flags','rate_limits','domain_contacts','domain_transfers','nameserver_hosts','dnssec_records','domain_documents','ssl_validation_checks','hosting_migrations','notification_preferences','notification_deliveries','abuse_reports'] loop
    execute format('alter table public.%I enable row level security',t);
  end loop;
end $$;

create policy "profiles_read_self_or_admin" on public.profiles for select to authenticated using(id=auth.uid() or public.is_platform_admin());
create policy "profiles_update_self_safe" on public.profiles for update to authenticated using(id=auth.uid()) with check(id=auth.uid());
create policy "organizations_read_members" on public.organizations for select to authenticated using(public.is_org_member(id) or public.is_platform_admin());
create policy "organizations_create_owner" on public.organizations for insert to authenticated with check(created_by=auth.uid());
create policy "organizations_update_admin" on public.organizations for update to authenticated using(public.has_org_permission(id,array['admin'])) with check(public.has_org_permission(id,array['admin']));
create policy "members_read_org" on public.organization_members for select to authenticated using(user_id=auth.uid() or public.has_org_permission(organization_id,array['admin']));
create policy "members_admin_manage" on public.organization_members for all to authenticated using(public.has_org_permission(organization_id,array['admin'])) with check(public.has_org_permission(organization_id,array['admin']));
create policy "contacts_read_owner" on public.contacts for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin());
create policy "contacts_write_owner" on public.contacts for all to authenticated using((user_id=auth.uid() and organization_id is null) or (user_id is null and organization_id is not null and public.has_org_permission(organization_id,array['admin','billing']))) with check((user_id=auth.uid() and organization_id is null) or (user_id is null and organization_id is not null and public.has_org_permission(organization_id,array['admin','billing'])));
create policy "public_catalog_read" on public.catalog_products for select to anon,authenticated using(published and active or public.is_platform_admin());
create policy "price_versions_admin" on public.price_versions for select to authenticated using(public.is_platform_admin());
create policy "price_rules_admin" on public.price_rules for select to authenticated using(public.is_platform_admin());
create policy "sync_runs_admin" on public.catalog_sync_runs for select to authenticated using(public.is_platform_admin());
create policy "carts_owner" on public.carts for all to authenticated using(user_id=auth.uid() or (organization_id is not null and public.has_org_permission(organization_id,array['admin','billing']))) with check(user_id=auth.uid() or (organization_id is not null and public.has_org_permission(organization_id,array['admin','billing'])));
create policy "cart_items_owner" on public.cart_items for all to authenticated using(exists(select 1 from public.carts c where c.id=cart_id and (c.user_id=auth.uid() or (c.organization_id is not null and public.has_org_permission(c.organization_id,array['admin','billing']))))) with check(exists(select 1 from public.carts c where c.id=cart_id and (c.user_id=auth.uid() or (c.organization_id is not null and public.has_org_permission(c.organization_id,array['admin','billing'])))));
create policy "quotes_read_owner" on public.quotes for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin());
create policy "provider_operations_admin" on public.provider_operations for select to authenticated using(public.is_platform_admin());
create policy "orders_read_owner" on public.orders for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin());
create policy "order_items_read_owner" on public.order_items for select to authenticated using(exists(select 1 from public.orders o where o.id=order_id and (o.user_id=auth.uid() or (o.organization_id is not null and public.is_org_member(o.organization_id)) or public.is_platform_admin())));
create policy "domains_read_owner" on public.domains for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin());
create policy "domain_events_read_owner" on public.domain_events for select to authenticated using(exists(select 1 from public.domains d where d.id=domain_id and (d.user_id=auth.uid() or (d.organization_id is not null and public.is_org_member(d.organization_id)) or public.is_platform_admin())));
create policy "dns_zones_read_owner" on public.dns_zones for select to authenticated using(exists(select 1 from public.domains d where d.id=domain_id and (d.user_id=auth.uid() or (d.organization_id is not null and public.is_org_member(d.organization_id)) or public.is_platform_admin())));
create policy "dns_records_read_owner" on public.dns_records for select to authenticated using(exists(select 1 from public.dns_zones z join public.domains d on d.id=z.domain_id where z.id=zone_id and (d.user_id=auth.uid() or (d.organization_id is not null and public.is_org_member(d.organization_id)) or public.is_platform_admin())));
create policy "dns_snapshots_read_owner" on public.dns_snapshots for select to authenticated using(exists(select 1 from public.dns_zones z join public.domains d on d.id=z.domain_id where z.id=zone_id and (d.user_id=auth.uid() or public.is_org_member(d.organization_id) or public.is_platform_admin())));
create policy "ssl_read_owner" on public.ssl_certificates for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin());
create policy "hosting_read_owner" on public.hosting_accounts for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin());
create policy "payments_read_owner" on public.payments for select to authenticated using(exists(select 1 from public.orders o where o.id=order_id and (o.user_id=auth.uid() or (o.organization_id is not null and public.is_org_member(o.organization_id)) or public.is_platform_admin())));
create policy "invoices_read_owner" on public.invoices for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin());
create policy "refunds_admin_read" on public.refunds for select to authenticated using(public.is_platform_admin());
create policy "partners_read_member" on public.partners for select to authenticated using(exists(select 1 from public.organization_members m where m.organization_id=partners.organization_id and m.user_id=auth.uid()) or public.is_platform_admin());
create policy "partner_ledger_read_member" on public.partner_ledger for select to authenticated using(exists(select 1 from public.partners p join public.organization_members m on m.organization_id=p.organization_id where p.id=partner_id and m.user_id=auth.uid()) or public.is_platform_admin());
create policy "tickets_read_owner" on public.tickets for select to authenticated using(user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_staff());
create policy "tickets_create_owner" on public.tickets for insert to authenticated with check(user_id=auth.uid() and (organization_id is null or public.is_org_member(organization_id)));
create policy "tickets_update_staff" on public.tickets for update to authenticated using(public.is_platform_staff()) with check(public.is_platform_staff());
create policy "messages_read_owner" on public.ticket_messages for select to authenticated using(public.is_platform_staff() or (exists(select 1 from public.tickets t where t.id=ticket_id and (t.user_id=auth.uid() or (t.organization_id is not null and public.is_org_member(t.organization_id)))) and not internal_note));
create policy "messages_create_owner" on public.ticket_messages for insert to authenticated with check(author_id=auth.uid() and ((internal_note and public.is_platform_staff() and exists(select 1 from public.tickets t where t.id=ticket_id)) or (not internal_note and exists(select 1 from public.tickets t where t.id=ticket_id and (t.user_id=auth.uid() or (t.organization_id is not null and public.is_org_member(t.organization_id)) or public.is_platform_staff())))));
create policy "domain_contacts_read_owner" on public.domain_contacts for select to authenticated using(exists(select 1 from public.domains d where d.id=domain_id and (d.user_id=auth.uid() or (d.organization_id is not null and public.is_org_member(d.organization_id)) or public.is_platform_admin())));
create policy "transfers_read_owner" on public.domain_transfers for select to authenticated using(user_id=auth.uid() or public.is_platform_admin());
create policy "nameserver_hosts_read_owner" on public.nameserver_hosts for select to authenticated using(exists(select 1 from public.domains d where d.id=domain_id and (d.user_id=auth.uid() or (d.organization_id is not null and public.is_org_member(d.organization_id)) or public.is_platform_admin())));
create policy "dnssec_read_owner" on public.dnssec_records for select to authenticated using(exists(select 1 from public.domains d where d.id=domain_id and (d.user_id=auth.uid() or (d.organization_id is not null and public.is_org_member(d.organization_id)) or public.is_platform_admin())));
create policy "domain_documents_read_owner" on public.domain_documents for select to authenticated using(exists(select 1 from public.domains d where d.id=domain_id and (d.user_id=auth.uid() or (d.organization_id is not null and public.is_org_member(d.organization_id)) or public.is_platform_admin())));
create policy "ssl_validation_read_owner" on public.ssl_validation_checks for select to authenticated using(exists(select 1 from public.ssl_certificates s where s.id=certificate_id and (s.user_id=auth.uid() or (s.organization_id is not null and public.is_org_member(s.organization_id)) or public.is_platform_admin())));
create policy "hosting_migrations_read_owner" on public.hosting_migrations for select to authenticated using(user_id=auth.uid() or public.is_platform_admin());
create policy "hosting_migrations_create_owner" on public.hosting_migrations for insert to authenticated with check(user_id=auth.uid());
create policy "notification_preferences_owner" on public.notification_preferences for all to authenticated using(user_id=auth.uid()) with check(user_id=auth.uid());
create policy "notification_deliveries_admin" on public.notification_deliveries for select to authenticated using(public.is_platform_admin());
create policy "abuse_report_admin" on public.abuse_reports for select to authenticated using(public.is_platform_admin());
create policy "abuse_report_create" on public.abuse_reports for insert to authenticated with check(reporter_id=auth.uid());
create policy "notifications_read_owner" on public.notifications for select to authenticated using(user_id=auth.uid() or public.is_platform_admin());
create policy "audit_admin_read" on public.audit_logs for select to authenticated using(public.is_platform_admin());
create policy "flags_public_read" on public.feature_flags for select to anon,authenticated using(enabled or public.is_platform_admin());

-- No direct client writes to provider state, money, financial ledger, job queue, audit trail, or rate limits.
revoke insert,update,delete on public.catalog_products,public.price_versions,public.catalog_sync_runs,public.quotes,public.orders,public.order_items,public.provider_orders,public.domains,public.domain_events,public.dns_zones,public.dns_records,public.dns_snapshots,public.ssl_certificates,public.hosting_accounts,public.payments,public.payment_events,public.invoices,public.refunds,public.partner_ledger,public.audit_logs,public.background_jobs,public.rate_limits from anon,authenticated;

-- Updated-at triggers for mutable operational records.
do $$ declare t text; begin
  foreach t in array array['profiles','organizations','contacts','catalog_products','carts','orders','provider_orders','domains','dns_zones','dns_records','ssl_certificates','hosting_accounts','payments','tickets','background_jobs'] loop
    execute format('drop trigger if exists set_updated_at on public.%I',t);
    execute format('create trigger set_updated_at before update on public.%I for each row execute function public.set_updated_at()',t);
  end loop;
end $$;

create index if not exists orders_user_created_idx on public.orders(user_id,created_at desc);
create index if not exists domains_user_expiry_idx on public.domains(user_id,expires_at);
create index if not exists tickets_user_updated_idx on public.tickets(user_id,updated_at desc);
create index if not exists notifications_unread_idx on public.notifications(user_id,created_at desc) where read_at is null;
create index if not exists background_jobs_due_idx on public.background_jobs(queue,run_after) where status in ('queued','retry');
create index if not exists audit_created_idx on public.audit_logs(created_at desc);
