-- Perfis: nova permissão "ver_validador" — acesso ao Validador de NF.
-- (aplicar depois de 20261125_perfis_todas_permissoes.sql; pode rodar de novo sem problema)
--
-- Antes, todo usuário ativo abria a aba "Validador NF". Agora ela é uma permissão liga/desliga do perfil
-- (Supervisor e Operador; o Administrador tem todas, sempre).
-- Para não cortar o acesso de ninguém no dia em que o SQL roda, todos os perfis que já existem recebem a
-- permissão; o administrador desliga depois nos perfis que não devem ver o validador.
--
-- A regra vale no banco, não só na tela: sem a permissão, as tabelas do validador (base salva, Pedido/
-- Responsável/Comprador e cargas) não devolvem nada, não dá para gravar dados nem carregar relatório, e
-- "Criar card" pelo validador é recusado. O acesso por empresa/obra (validador_acessos) continua valendo
-- para quem tem a permissão.

-- 1) Catálogo: "ver_validador" para os dois níveis -----------------------------------------------------
create or replace function public.permissoes_do_nivel(p_nivel text)
 returns text[]
 language sql
 immutable
as $$
  select case
    when p_nivel in ('supervisor', 'operador') then
      array['cadastrar_nota', 'editar_card', 'concluir_card', 'escalar_pendencias', 'mover_cards', 'distribuir_cards',
            'alterar_prioridade', 'validar_lancamento', 'excluir_anexos', 'importar',
            'gerenciar_obras', 'ver_auditoria', 'ver_usuarios', 'ver_validador']
      || case when p_nivel = 'operador' then array['ver_cards_coluna'] else array[]::text[] end
    else array[]::text[]
  end;
$$;

-- 2) Quem já existe continua com acesso (só na primeira vez que o SQL roda) ----------------------------
do $$
begin
  if not exists (select 1 from public.perfis where 'ver_validador' = any(permissoes)) then
    update public.perfis set permissoes = permissoes || array['ver_validador']
     where nivel in ('supervisor', 'operador');
  end if;
end;
$$;

-- 3) Regras no banco ------------------------------------------------------------------------------------
-- Restritivas: somam-se (com "e") às regras que já existem; só tiram acesso de quem não tem a permissão.
drop policy if exists validador_nf_notas_permissao on public.validador_nf_notas;
create policy validador_nf_notas_permissao on public.validador_nf_notas as restrictive for select to authenticated
  using ((select public.tem_permissao('ver_validador')));

drop policy if exists validador_nf_dados_permissao on public.validador_nf_dados;
create policy validador_nf_dados_permissao on public.validador_nf_dados as restrictive for all to authenticated
  using ((select public.tem_permissao('ver_validador')))
  with check ((select public.tem_permissao('ver_validador')));

drop policy if exists validador_nf_cargas_permissao on public.validador_nf_cargas;
create policy validador_nf_cargas_permissao on public.validador_nf_cargas as restrictive for select to authenticated
  using ((select public.tem_permissao('ver_validador')));

-- Carregar relatório na base (admin, ou supervisor com "todas") também exige a permissão.
create or replace function public.validador_pode_carregar()
 returns boolean
 language sql
 stable
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
  select public.current_is_active() and public."current_role"() in ('admin', 'supervisor') and public.validador_ve_tudo()
     and public.tem_permissao('ver_validador');
$function$;

-- "Criar card" pelo validador (security definer, lê a base sem RLS): exige a permissão.
do $$
declare
  v_def text;
  v_novo text;
  v_marca constant text := 'tem_permissao(''ver_validador'')';
begin
  select pg_get_functiondef(p.oid) into v_def
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public' and p.proname = 'validador_criar_card';
  if v_def is null or position(v_marca in v_def) > 0 then
    return;
  end if;
  v_novo := regexp_replace(v_def,
    'if not public\.current_is_active\(\) or ',
    'if not public.current_is_active() or not public.' || v_marca || ' or ');
  if v_novo = v_def then
    raise exception 'validador_criar_card: não achei onde incluir a checagem da permissão.';
  end if;
  execute v_novo;
end;
$$;
