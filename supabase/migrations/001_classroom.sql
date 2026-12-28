-- Additive migration for the existing educational database.
-- Do not apply to a different project. No existing student records are changed.
begin;
create table public.myedu_account_links (
 account_id uuid not null references auth.users(id) on delete cascade,
 student_id uuid not null references public.students(id),
 role text not null check (role in ('student','parent')),
 primary key(account_id,student_id)
);
create table public.myedu_lessons (
 id uuid primary key default gen_random_uuid(),
 teacher_id uuid not null references public.teacher_profiles(id),
 student_id uuid not null references public.students(id),
 starts_at timestamptz not null,
 status text not null default 'planned' check (status in ('planned','completed','cancelled')),
 completed_at timestamptz,
 check ((status='completed')=(completed_at is not null))
);
create table public.myedu_progress (
 id uuid primary key default gen_random_uuid(),
 teacher_id uuid not null references public.teacher_profiles(id),
 student_id uuid not null references public.students(id),
 observed_on date not null default current_date,
 topic text not null check(length(topic) between 1 and 150),
 independence text not null check(independence in ('independent','some_support','needs_support','not_started')),
 observation text not null default '',
 next_step text not null default ''
);
create table public.myedu_homework (
 id uuid primary key default gen_random_uuid(),
 teacher_id uuid not null references public.teacher_profiles(id),
 student_id uuid not null references public.students(id),
 title text not null check(length(title) between 1 and 200),
 instructions text not null default '',
 due_on date,
 completed_at timestamptz,
 created_at timestamptz not null default now()
);
create table public.myedu_board_state (
 lesson_id uuid primary key references public.myedu_lessons(id),
 state jsonb not null default '{"items":[],"bg":"grid"}'::jsonb,
 revision bigint not null default 0 check(revision>=0),
 updated_at timestamptz not null default now()
);
create index myedu_lessons_student_idx on public.myedu_lessons(student_id,starts_at);
create index myedu_progress_student_idx on public.myedu_progress(student_id,observed_on desc);
create index myedu_homework_student_idx on public.myedu_homework(student_id,due_on);
-- Security-definer helpers use only the authenticated caller, never a caller-supplied identity.
create function public.myedu_is_teacher_of(p_student uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.students s join public.student_groups g on g.id=s.group_id
 where s.id=p_student and g.teacher_id=auth.uid() and s.is_active);
$$;
create function public.myedu_has_role(p_student uuid,p_role text) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.myedu_account_links l join public.students s on s.id=l.student_id
 where l.student_id=p_student and l.account_id=auth.uid() and l.role=p_role and s.is_active);
$$;
create function public.myedu_student_list() returns table(student_id uuid,display_name text,role text)
language sql stable security definer set search_path='' as $$
 select s.id,s.display_name,'teacher'::text from public.students s where public.myedu_is_teacher_of(s.id)
 union all
 select s.id,s.display_name,l.role from public.myedu_account_links l join public.students s on s.id=l.student_id
 where l.account_id=auth.uid() and s.is_active;
$$;
create function public.myedu_can_enter_lesson(p_lesson uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.myedu_lessons l where l.id=p_lesson and l.status<>'cancelled'
 and ((l.teacher_id=auth.uid() and public.myedu_is_teacher_of(l.student_id)) or public.myedu_has_role(l.student_id,'student')));
$$;
alter table public.myedu_account_links enable row level security;
alter table public.myedu_lessons enable row level security;
alter table public.myedu_progress enable row level security;
alter table public.myedu_homework enable row level security;
alter table public.myedu_board_state enable row level security;
revoke all on public.myedu_account_links, public.myedu_lessons, public.myedu_progress, public.myedu_homework, public.myedu_board_state from public, anon, authenticated;
grant select on public.myedu_account_links, public.myedu_lessons, public.myedu_progress, public.myedu_homework, public.myedu_board_state to authenticated;
grant insert on public.myedu_lessons, public.myedu_progress, public.myedu_homework to authenticated;
grant update(starts_at,status,completed_at) on public.myedu_lessons to authenticated;
grant update(observed_on,topic,independence,observation,next_step) on public.myedu_progress to authenticated;
grant update(title,instructions,due_on,completed_at) on public.myedu_homework to authenticated;
create policy myedu_links_self on public.myedu_account_links for select to authenticated using(account_id=auth.uid());
create policy myedu_lessons_read on public.myedu_lessons for select to authenticated using (
 (teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id)) or public.myedu_has_role(student_id,'student') or public.myedu_has_role(student_id,'parent'));
create policy myedu_lessons_insert on public.myedu_lessons for insert to authenticated with check(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id));
create policy myedu_lessons_update on public.myedu_lessons for update to authenticated using(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id)) with check(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id));
create policy myedu_progress_read on public.myedu_progress for select to authenticated using(
 (teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id)) or public.myedu_has_role(student_id,'parent'));
create policy myedu_progress_insert on public.myedu_progress for insert to authenticated with check(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id));
create policy myedu_progress_update on public.myedu_progress for update to authenticated using(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id)) with check(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id));
create policy myedu_homework_read on public.myedu_homework for select to authenticated using(
 (teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id)) or public.myedu_has_role(student_id,'student'));
create policy myedu_homework_insert on public.myedu_homework for insert to authenticated with check(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id));
create policy myedu_homework_update on public.myedu_homework for update to authenticated using(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id)) with check(teacher_id=auth.uid() and public.myedu_is_teacher_of(student_id));
create policy myedu_board_read on public.myedu_board_state for select to authenticated using(public.myedu_can_enter_lesson(lesson_id));
-- Compare-and-swap: simultaneous edits cannot silently replace a newer revision.
create function public.myedu_save_board(p_lesson uuid,p_revision bigint,p_state jsonb) returns bigint
language plpgsql security definer set search_path='' as $$
declare next_revision bigint;
begin
 if not public.myedu_can_enter_lesson(p_lesson) then raise exception 'Lesson access denied' using errcode='42501'; end if;
 if p_state is null or jsonb_typeof(p_state)<>'object' or jsonb_typeof(p_state->'items') is distinct from 'array' or coalesce(p_state->>'bg','') not in ('grid','plain','ruled') or octet_length(p_state::text)>1048576 then raise exception 'Invalid board state' using errcode='22023'; end if;
 insert into public.myedu_board_state(lesson_id) values(p_lesson) on conflict do nothing;
 update public.myedu_board_state set state=p_state,revision=revision+1,updated_at=now() where lesson_id=p_lesson and revision=p_revision returning revision into next_revision;
 if next_revision is null then raise exception 'Board revision conflict' using errcode='40001'; end if;
 return next_revision;
end;
$$;
create function public.myedu_complete_homework(p_id uuid) returns void
language plpgsql security definer set search_path='' as $$
begin
 update public.myedu_homework h set completed_at=coalesce(h.completed_at,now()) where h.id=p_id and public.myedu_has_role(h.student_id,'student');
 if not found then raise exception 'Homework access denied' using errcode='42501'; end if;
end;
$$;
revoke all on function public.myedu_is_teacher_of(uuid),public.myedu_has_role(uuid,text),public.myedu_student_list(),public.myedu_can_enter_lesson(uuid),public.myedu_save_board(uuid,bigint,jsonb),public.myedu_complete_homework(uuid) from public,anon,authenticated;
grant execute on function public.myedu_is_teacher_of(uuid),public.myedu_has_role(uuid,text),public.myedu_student_list(),public.myedu_can_enter_lesson(uuid),public.myedu_save_board(uuid,bigint,jsonb),public.myedu_complete_homework(uuid) to authenticated;
commit;
-- Identity links are provisioned only via a verified administrator, never by the client.
-- Legacy code/session login is untouched; new cabinet access requires a linked Auth account.
