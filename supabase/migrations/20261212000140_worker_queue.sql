create or replace function public.claim_background_job(p_queue text,p_worker_id text)
returns setof public.background_jobs language plpgsql security definer set search_path=public as $$
declare job public.background_jobs%rowtype;
begin
  -- A worker crash after a provider write is ambiguous; never replay it blindly.
  update public.background_jobs set status='dead',safe_error='worker_lease_expired_manual_reconciliation_required',updated_at=now()
  where queue=p_queue and status='running' and locked_at<now()-interval '10 minutes';
  select * into job from public.background_jobs where queue=p_queue and status in ('queued','retry') and run_after<=now()
  order by run_after,created_at for update skip locked limit 1;
  if not found then return; end if;
  update public.background_jobs set status='running',locked_at=now(),attempts=attempts+1,updated_at=now() where id=job.id returning * into job;
  return next job;
end; $$;
create or replace function public.finish_background_job(p_job_id uuid,p_status text,p_error_code text default null,p_safe_error text default null)
returns void language plpgsql security definer set search_path=public as $$
begin
  if p_status not in ('done','dead','retry') then raise exception 'invalid_job_status'; end if;
  update public.background_jobs set status=p_status,locked_at=null,last_error_code=left(p_error_code,120),safe_error=left(p_safe_error,250),run_after=case when p_status='retry' then now()+interval '5 minutes' else run_after end,updated_at=now()
  where id=p_job_id and status='running';
  if not found then raise exception 'job_not_locked'; end if;
end; $$;
revoke all on function public.claim_background_job(text,text) from public,anon,authenticated;
revoke all on function public.finish_background_job(uuid,text,text,text) from public,anon,authenticated;
grant execute on function public.claim_background_job(text,text) to service_role;
grant execute on function public.finish_background_job(uuid,text,text,text) to service_role;
