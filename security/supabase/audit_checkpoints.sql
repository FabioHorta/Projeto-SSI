-- External audit checkpoint storage (run only in Dani's separate Supabase project).
-- Reviewed against the Supabase Storage RLS documentation on 2026-11-26.
-- This creates no Auth users and contains no credentials.

begin;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('audit-checkpoints', 'audit-checkpoints', false, 65536, array['application/json'])
on conflict (id) do update set public = false, file_size_limit = 65536, allowed_mime_types = array['application/json'];

drop policy if exists "audit uploader insert immutable checkpoint" on storage.objects;
create policy "audit uploader insert immutable checkpoint"
on storage.objects
for insert
to authenticated
with check (bucket_id = 'audit-checkpoints');

-- Restrictive policies still apply if a later permissive policy is broader.
drop policy if exists "audit bucket restrict insert" on storage.objects;
create policy "audit bucket restrict insert"
on storage.objects as restrictive
for insert
to public
with check (
    bucket_id <> 'audit-checkpoints' or (
        (select auth.jwt()->'app_metadata'->>'audit_role') = 'checkpoint_uploader'
        and (select auth.jwt()->'app_metadata'->>'audit_chain_id') in ('ssi-audit', 'permissions-test')
        and cardinality(storage.foldername(name)) = 1
        and (storage.foldername(name))[1] =
            (select auth.jwt()->'app_metadata'->>'audit_chain_id')
        and storage.filename(name) ~ '^[0-9]{12}-[0-9a-f]{64}\.json$'
    )
);

drop policy if exists "audit verifier read checkpoints" on storage.objects;
create policy "audit verifier read checkpoints"
on storage.objects
for select
to authenticated
using (bucket_id = 'audit-checkpoints');

drop policy if exists "audit bucket restrict select" on storage.objects;
create policy "audit bucket restrict select"
on storage.objects as restrictive
for select
to public
using (
    bucket_id <> 'audit-checkpoints' or (
        (select auth.jwt()->'app_metadata'->>'audit_role') = 'checkpoint_verifier'
        and cardinality(storage.foldername(name)) = 1
        and (storage.foldername(name))[1] =
            (select auth.jwt()->'app_metadata'->>'audit_chain_id')
    )
);

drop policy if exists "audit bucket prohibit update" on storage.objects;
create policy "audit bucket prohibit update"
on storage.objects as restrictive
for update
to public
using (bucket_id <> 'audit-checkpoints')
with check (bucket_id <> 'audit-checkpoints');

drop policy if exists "audit bucket prohibit delete" on storage.objects;
create policy "audit bucket prohibit delete"
on storage.objects as restrictive
for delete
to public
using (bucket_id <> 'audit-checkpoints');

-- These guards constrain RLS subjects. Administrators with BYPASSRLS can
-- remove objects and change policies. Keep the bucket private.

commit;
