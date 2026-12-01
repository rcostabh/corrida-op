-- 1.46.0 — APLICAR NO SUPABASE ANTES DE PUBLICAR (projeto fjroscujmyrjxatakcpo)
-- a) status 'inativo' (Paciente inativo); b) fonte da venda no fechamento.

alter table agendamentos add column if not exists fonte_venda text;
alter table agendamentos drop constraint if exists agendamentos_fonte_venda_ok;
alter table agendamentos add constraint agendamentos_fonte_venda_ok check (fonte_venda is null or fonte_venda in ('lead','indicacao','repique'));
alter table agendamentos drop constraint if exists agendamentos_status_check;
alter table agendamentos add constraint agendamentos_status_check check (status = any (array['agendado','confirmado','atendido','fechado','nao_fechou','faltou','nao_apto','inativo']));

-- gatilho: nuv e fonte só existem em agendamento fechado
create or replace function _ag_nuv_so_fechado() returns trigger language plpgsql as $$
begin if new.status is distinct from 'fechado' then new.nuv := false; new.fonte_venda := null; end if; return new; end $$;

drop function if exists public.definir_resultado(bigint, text, bigint, text);
CREATE OR REPLACE FUNCTION public.definir_resultado(p_id bigint, p_resultado text, p_motivo bigint DEFAULT NULL, p_obs text DEFAULT NULL, p_fonte text DEFAULT NULL)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path TO 'public'
AS $function$
declare a agendamentos; m motivos_nao_fechou; obs text := nullif(trim(coalesce(p_obs,'')),''); pode boolean; res text := p_resultado; novo text; nome_antigo text; v_nuv boolean := false;
begin
  if res = 'confirmado' then res := 'desfazer'; end if;
  if res = 'fechado_nuv' then res := 'fechado'; v_nuv := true; end if;
  if res not in ('atendido','fechado','nao_fechou','nao_apto','inativo','desfazer') then raise exception 'Resultado inválido.'; end if;
  select * into a from agendamentos where id = p_id and excluido_em is null;
  if not found then raise exception 'Agendamento não encontrado.'; end if;
  pode := a.tele_id = meu_id() or sou_gestor() or (sou_gerente() and a.clinica_id in (select minhas_clinicas()) and public._escopo_ok(a.tele_id));
  if not pode then raise exception 'Você não tem permissão para alterar este agendamento.'; end if;

  if res = 'desfazer' then
    select nome into nome_antigo from motivos_nao_fechou where id = a.motivo_id;
    novo := case a.status
      when 'atendido' then 'confirmado'
      when 'fechado' then 'atendido'
      when 'nao_apto' then 'confirmado'
      when 'inativo' then 'confirmado'
      when 'nao_fechou' then case when nome_antigo = 'Paciente não compareceu' then 'confirmado' else 'atendido' end
      else null end;
    if novo is null then raise exception 'Este agendamento não tem resultado para desfazer.'; end if;
    update agendamentos set status = novo, nuv = false, fonte_venda = null, motivo_id = null, motivo_obs = null,
        resultado_em = case when novo = 'atendido' then now() end, resultado_por = case when novo = 'atendido' then meu_id() end
      where id = p_id;
    insert into agendamentos_log(agendamento_id, usuario_id, acao, antes, depois)
      values (p_id, meu_id(), 'resultado', jsonb_build_object('status', a.status, 'nuv', a.nuv, 'fonte', a.fonte_venda, 'motivo', nome_antigo, 'obs', a.motivo_obs), jsonb_build_object('status', novo));
    return;
  end if;

  if a.data_agendamento > _hoje_br() then raise exception 'O resultado só pode ser marcado a partir do dia do atendimento.'; end if;
  if res = 'atendido' then
    if a.status in ('atendido','fechado','nao_fechou','nao_apto','inativo') then return; end if;
    m := null; obs := null;
  elsif res = 'fechado' then
    if p_fonte is null or p_fonte not in ('lead','indicacao','repique') then raise exception 'Escolha a fonte da venda (Lead, Indicação ou Repique).'; end if;
    if a.status = 'fechado' and a.nuv = v_nuv and a.fonte_venda is not distinct from p_fonte then return; end if;
    if a.status not in ('atendido','agendado','confirmado','faltou','fechado') then raise exception 'Este agendamento não pode ser marcado como fechado agora.'; end if;
    m := null; obs := null;
  elsif res in ('nao_apto','inativo') then
    if a.status = res then return; end if;
    if a.status in ('fechado','nao_fechou') then raise exception 'Este agendamento já tem resultado. Desfaça o resultado antes.'; end if;
    m := null; obs := null;
  else -- nao_fechou
    select * into m from motivos_nao_fechou where id = p_motivo and ativo;
    if not found then raise exception 'Escolha o motivo de não ter fechado.'; end if;
    if m.exige_obs and obs is null then raise exception 'Descreva o motivo na observação.'; end if;
  end if;

  update agendamentos set status = res, nuv = (res = 'fechado' and v_nuv),
      fonte_venda = case when res = 'fechado' then p_fonte end,
      motivo_id = case when res = 'nao_fechou' then m.id end,
      motivo_obs = case when res = 'nao_fechou' then obs end,
      resultado_em = now(), resultado_por = meu_id()
    where id = p_id;
  insert into agendamentos_log(agendamento_id, usuario_id, acao, antes, depois)
    values (p_id, meu_id(), 'resultado',
      jsonb_build_object('status', a.status, 'nuv', a.nuv, 'fonte', a.fonte_venda, 'motivo', (select nome from motivos_nao_fechou where id = a.motivo_id), 'obs', a.motivo_obs),
      jsonb_build_object('status', res, 'nuv', (res = 'fechado' and v_nuv), 'fonte', case when res = 'fechado' then p_fonte end, 'motivo', m.nome, 'obs', obs));
end $function$;
grant execute on function public.definir_resultado(bigint, text, bigint, text, text) to authenticated;
