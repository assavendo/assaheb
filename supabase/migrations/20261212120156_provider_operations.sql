-- Provider operation records already exist in 00100; only extend the safe lifecycle here.
alter table public.provider_operations drop constraint if exists provider_operations_status_check;
alter table public.provider_operations add constraint provider_operations_status_check check(status in('queued','processing','succeeded','failed','manual_review'));
create index if not exists provider_operations_entity_idx on public.provider_operations(entity_type,entity_id,created_at desc);
alter table public.provider_operations enable row level security;
revoke insert,update,delete on public.provider_operations from anon,authenticated;

drop policy if exists ssl_read_owner on public.ssl_certificates;
drop policy if exists hosting_read_owner on public.hosting_accounts;
create policy ssl_certificates_owner_read on public.ssl_certificates for select to authenticated using(
 user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin()
);
create policy hosting_accounts_owner_read on public.hosting_accounts for select to authenticated using(
 user_id=auth.uid() or (organization_id is not null and public.is_org_member(organization_id)) or public.is_platform_admin()
);

create or replace function public.prevent_profile_privilege_escalation()
returns trigger language plpgsql security definer set search_path=public as $$
begin
 if auth.uid() is not null and auth.uid()=old.id and (new.role is distinct from old.role or new.status is distinct from old.status or new.mfa_enrolled_at is distinct from old.mfa_enrolled_at or new.email is distinct from old.email) then
  raise exception 'Protected profile attributes must be changed through a verified privileged flow';
 end if;
 return new;
end;$$;
