-- GLOBAL CHAT v7: PRIVATE ROOM INVITATIONS + ROOM MANAGEMENT HARDENING
-- Run this once in Supabase SQL Editor.
-- Existing chat_rooms owner-only UPDATE/DELETE policies are retained/recreated.
-- Private-room membership is granted only through the invitation response function.

begin;

-- 1) Invitation records.
create table if not exists public.chat_room_invites (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.chat_rooms(id) on delete cascade,
  invited_by uuid not null references auth.users(id) on delete cascade,
  invitee_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending'
    check (status in ('pending', 'accepted', 'declined')),
  created_at timestamptz not null default now(),
  responded_at timestamptz,
  constraint chat_room_invites_no_self check (invited_by <> invitee_id)
);

-- Only one pending invitation per room/user pair.
create unique index if not exists chat_room_invites_one_pending
  on public.chat_room_invites (room_id, invitee_id)
  where status = 'pending';

create index if not exists chat_room_invites_inbox
  on public.chat_room_invites (invitee_id, created_at desc);

create index if not exists chat_room_invites_owner_view
  on public.chat_room_invites (room_id, created_at desc);

alter table public.chat_room_invites enable row level security;

-- Invitations are visible only to their sender, recipient, or room owner.
drop policy if exists "chat_room_invites_select_participants" on public.chat_room_invites;
create policy "chat_room_invites_select_participants"
on public.chat_room_invites
for select to authenticated
using (
  invited_by = auth.uid()
  or invitee_id = auth.uid()
  or public.is_chat_room_owner(room_id)
);

-- Only the owner of a private custom room can invite another user.
-- Already-member users and self-invites are rejected.
drop policy if exists "chat_room_invites_insert_room_owner" on public.chat_room_invites;
create policy "chat_room_invites_insert_room_owner"
on public.chat_room_invites
for insert to authenticated
with check (
  invited_by = auth.uid()
  and invitee_id <> auth.uid()
  and status = 'pending'
  and responded_at is null
  and exists (
    select 1
    from public.chat_rooms r
    where r.id = room_id
      and r.room_type = 'custom'
      and r.visibility = 'private'
      and r.owner_id = auth.uid()
  )
  and not exists (
    select 1
    from public.chat_room_members m
    where m.room_id = room_id
      and m.user_id = invitee_id
  )
);

-- No direct UPDATE/DELETE policy is provided. Status changes must use the
-- controlled response function below.

grant select, insert on public.chat_room_invites to authenticated;
revoke all on public.chat_room_invites from anon;

-- 2) Atomic invitation response.
-- Accepting adds the recipient to chat_room_members and marks the invite accepted.
-- Declining only marks the invite declined.
create or replace function public.respond_chat_room_invite(
  p_invite_id uuid,
  p_accept boolean
)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_invite public.chat_room_invites%rowtype;
  v_room public.chat_rooms%rowtype;
  v_user_id uuid := auth.uid();
begin
  if v_user_id is null then
    raise exception 'Authentication required';
  end if;

  if p_invite_id is null or p_accept is null then
    raise exception 'Invalid invitation response';
  end if;

  select *
    into v_invite
  from public.chat_room_invites
  where id = p_invite_id
  for update;

  if not found then
    raise exception 'Invitation not found';
  end if;

  if v_invite.invitee_id <> v_user_id then
    raise exception 'Only the invited user can respond';
  end if;

  if v_invite.status <> 'pending' then
    raise exception 'This invitation has already been answered';
  end if;

  select *
    into v_room
  from public.chat_rooms
  where id = v_invite.room_id
  for update;

  if not found or v_room.room_type <> 'custom' or v_room.visibility <> 'private'
     or v_room.owner_id <> v_invite.invited_by then
    raise exception 'This private room invitation is no longer valid';
  end if;

  if p_accept then
    insert into public.chat_room_members (room_id, user_id, role)
    values (v_invite.room_id, v_user_id, 'member')
    on conflict (room_id, user_id) do nothing;

    update public.chat_room_invites
       set status = 'accepted',
           responded_at = now()
     where id = p_invite_id;

    return 'accepted';
  else
    update public.chat_room_invites
       set status = 'declined',
           responded_at = now()
     where id = p_invite_id;

    return 'declined';
  end if;
end;
$$;

revoke all on function public.respond_chat_room_invite(uuid, boolean) from public;
revoke all on function public.respond_chat_room_invite(uuid, boolean) from anon;
grant execute on function public.respond_chat_room_invite(uuid, boolean) to authenticated;

-- 3) Tighten membership insertion.
-- Users may join public rooms themselves.
-- A room owner may create only their own owner membership row.
-- Private-room invite acceptance is handled by the SECURITY DEFINER function.
drop policy if exists "chat_members_insert_join_or_owner" on public.chat_room_members;
create policy "chat_members_insert_join_or_owner"
on public.chat_room_members
for insert to authenticated
with check (
  user_id = auth.uid()
  and (
    (
      role = 'member'
      and exists (
        select 1
        from public.chat_rooms r
        where r.id = room_id
          and r.room_type = 'custom'
          and r.visibility = 'public'
      )
    )
    or
    (
      role = 'owner'
      and exists (
        select 1
        from public.chat_rooms r
        where r.id = room_id
          and r.room_type = 'custom'
          and r.owner_id = auth.uid()
      )
    )
    or
    (
      role = 'member'
      and exists (
        select 1
        from public.chat_rooms r
        where r.id = room_id
          and r.room_type = 'global'
          and r.slug = 'global'
      )
    )
  )
);

-- 4) Reassert owner-only room editing and deletion.
drop policy if exists "chat_rooms_update_owner" on public.chat_rooms;
create policy "chat_rooms_update_owner"
on public.chat_rooms
for update to authenticated
using (owner_id = auth.uid() and room_type = 'custom')
with check (owner_id = auth.uid() and room_type = 'custom');

drop policy if exists "chat_rooms_delete_owner" on public.chat_rooms;
create policy "chat_rooms_delete_owner"
on public.chat_rooms
for delete to authenticated
using (owner_id = auth.uid() and room_type = 'custom');

commit;

-- Verification:
-- select to_regclass('public.chat_room_invites') as invitation_table;
-- select policyname, tablename
-- from pg_policies
-- where schemaname = 'public'
--   and tablename in ('chat_room_invites', 'chat_room_members', 'chat_rooms')
-- order by tablename, policyname;
