create table public.profiles (id uuid primary key references auth.users(id) on delete cascade, display_name text not null, role text not null check(role in ('teacher','student','parent')));
create table public.lessons (id uuid primary key default gen_random_uuid(), teacher_id uuid not null references public.profiles(id), student_id uuid not null references public.profiles(id), starts_at timestamptz not null, completed_at timestamptz, check(teacher_id<>student_id));
create table public.guardians (parent_id uuid references public.profiles(id), student_id uuid references public.profiles(id), primary key(parent_id,student_id));
alter table public.profiles enable row level security;
alter table public.lessons enable row level security;
alter table public.guardians enable row level security;
create policy profile_self on public.profiles for select to authenticated using(id=auth.uid());
create policy guardian_self on public.guardians for select to authenticated using(parent_id=auth.uid());
create policy lesson_read on public.lessons for select to authenticated using(teacher_id=auth.uid() or student_id=auth.uid() or exists(select 1 from public.guardians g where g.parent_id=auth.uid() and g.student_id=lessons.student_id));
create table public.board_state (lesson_id uuid primary key references public.lessons(id) on delete cascade, state jsonb not null default '{}'::jsonb, revision bigint not null default 0);
alter table public.board_state enable row level security;
create policy board_read on public.board_state for select to authenticated using(exists(select 1 from public.lessons l where l.id=lesson_id and (l.teacher_id=auth.uid() or l.student_id=auth.uid())));
-- Provision roles, guardian relationships, lessons and initial board state through a trusted server only.
-- Board writes intentionally disabled until revision checking and session authorization are implemented.
