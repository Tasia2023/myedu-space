-- Video signalling for a two-person, authenticated lesson. No media or passwords are stored.
begin;
create table public.myedu_call_signals (
 id bigint generated always as identity primary key,
 lesson_id uuid not null references public.myedu_lessons(id),
 sender_id uuid not null references auth.users(id),
 from_peer uuid not null,
 to_peer uuid,
 kind text not null check(kind in ('ready','offer','answer','ice','hangup')),
 payload jsonb not null default '{}'::jsonb,
 created_at timestamptz not null default now(),
 check(octet_length(payload::text)<=65536)
);
create index myedu_calls_lesson_id on public.myedu_call_signals(lesson_id,id);
alter table public.myedu_call_signals enable row level security;
revoke all on public.myedu_call_signals from public,anon,authenticated;
grant select on public.myedu_call_signals to authenticated;
create policy myedu_call_read on public.myedu_call_signals for select to authenticated using (
 created_at>now()-interval '5 minutes' and public.myedu_can_enter_lesson(lesson_id)
 and exists(select 1 from public.myedu_lessons l where l.id=lesson_id and l.status='planned')
);
create function public.myedu_post_signal(p_lesson uuid,p_from uuid,p_to uuid,p_kind text,p_payload jsonb)
returns bigint language plpgsql security definer set search_path='' as $$
declare new_id bigint;
begin
 if auth.uid() is null or not public.myedu_can_enter_lesson(p_lesson) or not exists(select 1 from public.myedu_lessons l where l.id=p_lesson and l.status='planned') then raise exception 'Lesson access denied' using errcode='42501'; end if;
 if p_from is null or p_kind is null or p_kind not in ('ready','offer','answer','ice','hangup') or p_payload is null or jsonb_typeof(p_payload)<>'object' or octet_length(p_payload::text)>65536 or (p_kind<>'ready' and p_to is null) then raise exception 'Invalid signal' using errcode='22023'; end if;
 delete from public.myedu_call_signals where lesson_id=p_lesson and created_at<now()-interval '5 minutes';
 if (select count(*) from public.myedu_call_signals where lesson_id=p_lesson and sender_id=auth.uid() and created_at>now()-interval '10 seconds')>=100 then raise exception 'Too many signals' using errcode='42900'; end if;
 insert into public.myedu_call_signals(lesson_id,sender_id,from_peer,to_peer,kind,payload) values(p_lesson,auth.uid(),p_from,p_to,p_kind,p_payload) returning id into new_id;
 return new_id;
end;
$$;
revoke all on function public.myedu_post_signal(uuid,uuid,uuid,text,jsonb) from public,anon,authenticated;
grant execute on function public.myedu_post_signal(uuid,uuid,uuid,text,jsonb) to authenticated;
commit;
