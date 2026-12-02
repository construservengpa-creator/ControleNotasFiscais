-- 🇧🇷 Importação automática das notas fiscais do Ambiente Nacional
--     (NF-e e CT-e pela Distribuição DF-e da SEFAZ/AN, NFS-e pelo ADN — nfse.gov.br).
--
-- Quem busca os documentos é a Edge Function "importar-ambiente-nacional", com o certificado A1
-- de cada empresa (conexão TLS mútua). Ela grava cada documento recebido em dfe_documentos e
-- depois chama rpc_dfe_processar, que transforma os documentos em cards pela mesma rotina das
-- importações do SIENGE:
--   * NF-e e NFS-e em que a empresa é destinatária/tomadora viram cards em "Importadas SIENGE"
--     (origem "nacional") — ou completam a nota que já existe (mesma chave / número + fornecedor);
--   * CT-e em que a empresa do grupo é tomadora vai para as notas fiscais que ele transporta
--     (rpc_analisar_cte_xml, como ao anexar o XML), ou para a nota que informou o nº do CT-e no
--     frete (rpc_vincular_ctes); sem nota correspondente vira card próprio. O XML do CT-e já entra
--     anexado, então a exigência do "XML do CT-e" fica cumprida;
--   * eventos de cancelamento / carta de correção viram comentário no card da nota.
-- Documentos emitidos antes da "data de início" (dfe_config) ficam registrados, mas não viram card —
-- a primeira consulta devolve até 3 meses de notas, muitas já lançadas.
--
-- O certificado (.pfx) e a senha ficam no Vault do Supabase (cifrados); só a Edge Function
-- (service_role) consegue lê-los. As tabelas novas têm RLS sem políticas: a tela usa as RPCs.

-- ---------------------------------------------------------------------------------------------
-- Origem "nacional"
alter table public.notas drop constraint if exists notas_origem_check;
alter table public.notas add constraint notas_origem_check
  check (origem = any (array['manual', 'sienge', 'estoque', 'nacional']));

-- A nota do Ambiente Nacional, como a do SIENGE, precisa da homologação do recebimento do
-- material para sair de Pendências.
do $do$
declare d text;
begin
  d := pg_get_functiondef('public.avaliar_transicao_status(public.notas, text)'::regprocedure);
  if position('p_nota.origem = ''sienge''' in d) > 0 then
    execute replace(d, 'p_nota.origem = ''sienge''', 'p_nota.origem in (''sienge'', ''nacional'')');
  end if;
end;
$do$;

-- ---------------------------------------------------------------------------------------------
-- rpc_importar_lote passa a aceitar "origem": "nacional" em cada item (padrão continua "sienge").
-- O resto é igual à versão anterior. O "drop table" no início permite chamá-la mais de uma vez
-- na mesma transação (rpc_dfe_processar chama uma vez por documento).
create or replace function public.rpc_importar_lote(p_notas jsonb)
 returns jsonb
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare
  v_role text := public.papel_para_acao();
  v_total int;
  v_importadas bigint[];
  v_nacionais bigint[];
  v_atualizadas bigint[];
  v_ignoradas int;
begin
  perform public.exigir_permissao('importar');
  if v_role not in ('admin', 'supervisor') then
    raise exception 'Você não tem permissão para executar esta ação.' using errcode = '42501';
  end if;
  if p_notas is null or jsonb_typeof(p_notas) <> 'array' or jsonb_array_length(p_notas) = 0 then
    raise exception 'Nenhum registro para importar.' using errcode = '22023';
  end if;

  v_total := jsonb_array_length(p_notas);

  drop table if exists pg_temp.tmp_matched;
  create temp table tmp_matched on commit drop as
  with raw as (
    select
      ord,
      trim(coalesce(item->>'numero', '')) as numero,
      trim(coalesce(item->>'fornecedor', '')) as fornecedor,
      nullif(trim(coalesce(item->>'chaveAcesso', '')), '') as chave,
      nullif(trim(coalesce(item->>'destinatario', '')), '') as destinatario,
      nullif(trim(coalesce(item->>'cnpjDestinatario', '')), '') as cnpj,
      nullif(regexp_replace(coalesce(item->>'cnpjEmitente', ''), '\D', '', 'g'), '') as cnpj_emitente,
      coalesce((item->>'valor')::numeric, 0) as valor,
      nullif(item->>'dataEmissao', '')::date as data_emissao,
      nullif(item->>'descricao', '') as descricao,
      case when item->>'origem' = 'nacional' then 'nacional' else 'sienge' end as origem
    from jsonb_array_elements(p_notas) with ordinality as t(item, ord)
  ),
  validos as (
    select * from raw where numero <> '' and fornecedor <> ''
  ),
  dedup as (
    select distinct on (lower(numero), lower(fornecedor)) *
    from validos
    order by lower(numero), lower(fornecedor), ord desc
  )
  select
    d.*,
    existente.id as existente_id,
    existente.destinatario as existente_destinatario,
    existente.cnpj_destinatario as existente_cnpj,
    existente.chave_acesso as existente_chave
  from dedup d
  left join lateral (
    select n.id, n.destinatario, n.cnpj_destinatario, n.chave_acesso
    from public.notas n
    where n.id = public.nota_duplicada_de(d.numero, d.fornecedor, d.valor, d.chave, null)
    limit 1
  ) existente on true;

  with to_update as (
    select * from tmp_matched
    where existente_id is not null
      and (
        (existente_destinatario is null and destinatario is not null)
        or (existente_cnpj is null and cnpj is not null)
        or (existente_chave is null and chave is not null)
      )
  ),
  upd as (
    update public.notas n set
      numero = m.numero,
      destinatario = coalesce(n.destinatario, m.destinatario),
      cnpj_destinatario = coalesce(n.cnpj_destinatario, m.cnpj),
      chave_acesso = coalesce(n.chave_acesso, m.chave),
      updated_at = now()
    from to_update m
    where n.id = m.existente_id
    returning n.id
  )
  select coalesce(array_agg(id), array[]::bigint[]) into v_atualizadas from upd;

  with obra_matches as (
    select
      regexp_replace(oc.cnpj, '\D', '', 'g') as cnpj_norm,
      array_agg(o.id order by o.nome) as obra_ids,
      array_agg(o.nome order by o.nome) as obra_nomes
    from public.obra_cnpjs oc
    join public.obras o on o.id = oc.obra_id
    group by regexp_replace(oc.cnpj, '\D', '', 'g')
  ),
  to_insert as (
    select m.*, om.obra_ids, om.obra_nomes
    from tmp_matched m
    left join obra_matches om
      on m.cnpj is not null and regexp_replace(m.cnpj, '\D', '', 'g') = om.cnpj_norm
    where m.existente_id is null
  ),
  ins as (
    insert into public.notas (
      numero, fornecedor, valor, data_emissao, descricao, sede, status,
      created_by, origem, chave_acesso, destinatario, cnpj_destinatario, obra_id, cnpj_emitente
    )
    select
      numero, fornecedor, valor, data_emissao,
      case
        when obra_ids is not null and array_length(obra_ids, 1) > 1
          then trim(both ' ' from coalesce(descricao, '') || ' [Possíveis obras: ' || array_to_string(obra_nomes, ', ') || ' — confirmar em Editar]')
        else descricao
      end,
      'AMETA', 'importadas_sienge',
      auth.uid(), origem, chave, destinatario, cnpj,
      case when obra_ids is not null and array_length(obra_ids, 1) = 1 then obra_ids[1] else null end,
      cnpj_emitente
    from to_insert
    on conflict (lower(numero), lower(fornecedor)) do nothing
    returning id, origem
  )
  select coalesce(array_agg(id), array[]::bigint[]),
         coalesce(array_agg(id) filter (where origem = 'nacional'), array[]::bigint[])
    into v_importadas, v_nacionais
    from ins;

  if array_length(v_importadas, 1) > 0 then
    insert into public.movements (nota_id, from_status, to_status, moved_by, method, note)
    select i, null, 'importadas_sienge', auth.uid(),
      case when i = any (v_nacionais) then 'importacao_nacional' else 'importacao_sienge' end,
      case when i = any (v_nacionais)
        then 'Importada do Ambiente Nacional (NF-e / CT-e / NFS-e) — dados incompletos, use "Editar" para completar.'
        else 'Importada do relatório SIENGE — dados incompletos, use "Editar" para completar.' end
    from unnest(v_importadas) i;
  end if;

  v_ignoradas := v_total - coalesce(array_length(v_importadas, 1), 0) - coalesce(array_length(v_atualizadas, 1), 0);

  perform public.registrar_auditoria(
    case when coalesce(array_length(v_nacionais, 1), 0) > 0 then 'notas_importadas_nacional' else 'notas_importadas_sienge' end,
    'nota_fiscal', null,
    jsonb_build_object('total', array_length(v_importadas,1), 'atualizadas', array_length(v_atualizadas,1), 'ignoradas', v_ignoradas));

  return jsonb_build_object('importadas', to_jsonb(v_importadas), 'atualizadas', to_jsonb(v_atualizadas), 'ignoradas', v_ignoradas);
end;
$function$;
revoke all on function public.rpc_importar_lote(jsonb) from public, anon;
grant execute on function public.rpc_importar_lote(jsonb) to authenticated;

-- ---------------------------------------------------------------------------------------------
-- Tabelas

-- Configuração geral (uma linha só).
create table if not exists public.dfe_config (
  id boolean primary key default true check (id),
  data_inicio date not null default current_date,      -- documentos emitidos antes disso não viram card
  busca_automatica boolean not null default false,     -- agendamento (pg_cron) ligado?
  executar_como uuid references public.profiles(id),   -- usuário em nome de quem a busca automática grava
  atualizado_por uuid references public.profiles(id),
  atualizado_em timestamptz not null default now()
);
insert into public.dfe_config (id) values (true) on conflict do nothing;

-- Certificado de cada empresa consultada. O arquivo e a senha ficam no Vault (vault_*_id);
-- aqui só os dados que a tela mostra.
create table if not exists public.dfe_certificados (
  cnpj text primary key check (cnpj ~ '^\d{14}$'),     -- CNPJ consultado
  uf text not null default '15' check (uf ~ '^\d{2}$'),-- código IBGE da UF (cUFAutor) — 15 = Pará
  tipos text[] not null default array['nfe', 'cte', 'nfse'],
  ativo boolean not null default true,
  titular text,
  cnpj_certificado text,
  validade timestamptz,
  vault_pfx_id uuid,
  vault_senha_id uuid,
  atualizado_por uuid references public.profiles(id),
  atualizado_em timestamptz not null default now()
);

-- Até onde já foi lido (NSU) de cada empresa em cada ambiente.
create table if not exists public.dfe_controle (
  cnpj text not null,
  tipo text not null check (tipo in ('nfe', 'cte', 'nfse')),
  ult_nsu bigint not null default 0,
  max_nsu bigint,
  ultima_consulta timestamptz,
  proxima_consulta timestamptz,                        -- a SEFAZ exige 1 h de espera quando não há mais nada
  ultimo_status text,
  ultima_mensagem text,
  primary key (cnpj, tipo)
);

-- Cada documento recebido.
create table if not exists public.dfe_documentos (
  id bigint generated always as identity primary key,
  tipo text not null check (tipo in ('nfe', 'cte', 'nfse')),
  cnpj_interessado text not null,
  nsu bigint not null,
  schema text,
  categoria text not null check (categoria in ('resumo', 'documento', 'evento', 'outro')),
  chave text,
  numero text,
  serie text,
  emitente text,
  cnpj_emitente text,
  destinatario text,
  cnpj_destinatario text,
  valor numeric,
  data_emissao date,
  evento text,
  dados jsonb not null default '{}'::jsonb,
  xml text,
  situacao text not null default 'pendente' check (situacao in ('pendente', 'importado', 'vinculado', 'ignorado', 'erro')),
  mensagem text,
  nota_id bigint references public.notas(id) on delete set null,
  recebido_em timestamptz not null default now(),
  processado_em timestamptz,
  unique (tipo, cnpj_interessado, nsu)
);
create index if not exists dfe_documentos_chave_idx on public.dfe_documentos (chave);
create index if not exists dfe_documentos_pendentes_idx on public.dfe_documentos (id) where situacao = 'pendente';
create index if not exists dfe_documentos_recebido_idx on public.dfe_documentos (recebido_em desc);

alter table public.dfe_config enable row level security;
alter table public.dfe_certificados enable row level security;
alter table public.dfe_controle enable row level security;
alter table public.dfe_documentos enable row level security;
revoke all on public.dfe_config, public.dfe_certificados, public.dfe_controle, public.dfe_documentos from anon, authenticated;

-- ---------------------------------------------------------------------------------------------
-- Certificado no Vault (só service_role — a Edge Function).
create or replace function public.dfe_salvar_credencial(
  p_cnpj text, p_uf text, p_tipos text[], p_pfx_base64 text, p_senha text,
  p_titular text, p_cnpj_certificado text, p_validade timestamptz, p_usuario uuid)
 returns void
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare
  v_cert public.dfe_certificados;
  v_pfx uuid;
  v_senha uuid;
begin
  if p_cnpj !~ '^\d{14}$' then raise exception 'CNPJ inválido.' using errcode = '22023'; end if;
  select * into v_cert from public.dfe_certificados where cnpj = p_cnpj;
  if v_cert.vault_pfx_id is not null and exists (select 1 from vault.secrets where id = v_cert.vault_pfx_id) then
    perform vault.update_secret(v_cert.vault_pfx_id, p_pfx_base64);
    v_pfx := v_cert.vault_pfx_id;
  else
    v_pfx := vault.create_secret(p_pfx_base64, 'dfe_pfx_' || p_cnpj || '_' || extract(epoch from clock_timestamp())::bigint, 'Certificado A1 (Ambiente Nacional) — ' || p_cnpj);
  end if;
  if v_cert.vault_senha_id is not null and exists (select 1 from vault.secrets where id = v_cert.vault_senha_id) then
    perform vault.update_secret(v_cert.vault_senha_id, p_senha);
    v_senha := v_cert.vault_senha_id;
  else
    v_senha := vault.create_secret(p_senha, 'dfe_senha_' || p_cnpj || '_' || extract(epoch from clock_timestamp())::bigint, 'Senha do certificado A1 — ' || p_cnpj);
  end if;

  insert into public.dfe_certificados as c (cnpj, uf, tipos, ativo, titular, cnpj_certificado, validade,
                                            vault_pfx_id, vault_senha_id, atualizado_por, atualizado_em)
  values (p_cnpj, coalesce(p_uf, '15'), coalesce(p_tipos, array['nfe', 'cte', 'nfse']), true, p_titular,
          p_cnpj_certificado, p_validade, v_pfx, v_senha, p_usuario, now())
  on conflict (cnpj) do update set
    uf = excluded.uf, tipos = excluded.tipos, ativo = true, titular = excluded.titular,
    cnpj_certificado = excluded.cnpj_certificado, validade = excluded.validade,
    vault_pfx_id = excluded.vault_pfx_id, vault_senha_id = excluded.vault_senha_id,
    atualizado_por = excluded.atualizado_por, atualizado_em = now();

  insert into public.audit_log (user_id, user_name, action, entity_type, entity_id, details)
  values (p_usuario, (select name from public.profiles where id = p_usuario), 'dfe_certificado_salvo', 'empresa', p_cnpj,
          jsonb_build_object('titular', p_titular, 'cnpjCertificado', p_cnpj_certificado, 'validade', p_validade, 'uf', p_uf, 'tipos', p_tipos));
end;
$function$;

create or replace function public.dfe_ler_credencial(p_cnpj text)
 returns table (cnpj text, uf text, tipos text[], pfx_base64 text, senha text)
 language sql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
  select c.cnpj, c.uf, c.tipos,
         (select decrypted_secret from vault.decrypted_secrets where id = c.vault_pfx_id),
         (select decrypted_secret from vault.decrypted_secrets where id = c.vault_senha_id)
    from public.dfe_certificados c
   where c.cnpj = p_cnpj and c.ativo;
$function$;

create or replace function public.dfe_remover_credencial(p_cnpj text, p_usuario uuid)
 returns void
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare v_cert public.dfe_certificados;
begin
  select * into v_cert from public.dfe_certificados where cnpj = p_cnpj;
  if not found then return; end if;
  delete from vault.secrets where id in (v_cert.vault_pfx_id, v_cert.vault_senha_id);
  delete from public.dfe_certificados where cnpj = p_cnpj;
  insert into public.audit_log (user_id, user_name, action, entity_type, entity_id, details)
  values (p_usuario, (select name from public.profiles where id = p_usuario), 'dfe_certificado_removido', 'empresa', p_cnpj, '{}'::jsonb);
end;
$function$;

-- Segredo que o agendamento (pg_cron) manda no cabeçalho da chamada à Edge Function.
do $do$
begin
  if not exists (select 1 from vault.secrets where name = 'dfe_agendamento_segredo') then
    perform vault.create_secret(encode(extensions.gen_random_bytes(32), 'hex'), 'dfe_agendamento_segredo',
                                'Ambiente Nacional: confere as chamadas agendadas à Edge Function importar-ambiente-nacional');
  end if;
end;
$do$;

create or replace function public.dfe_confere_agendamento(p_segredo text)
 returns boolean
 language sql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
  select coalesce(p_segredo, '') <> ''
     and exists (select 1 from vault.decrypted_secrets where name = 'dfe_agendamento_segredo' and decrypted_secret = p_segredo);
$function$;

revoke all on function public.dfe_salvar_credencial(text, text, text[], text, text, text, text, timestamptz, uuid) from public, anon, authenticated;
revoke all on function public.dfe_ler_credencial(text) from public, anon, authenticated;
revoke all on function public.dfe_remover_credencial(text, uuid) from public, anon, authenticated;
revoke all on function public.dfe_confere_agendamento(text) from public, anon, authenticated;
grant execute on function public.dfe_salvar_credencial(text, text, text[], text, text, text, text, timestamptz, uuid) to service_role;
grant execute on function public.dfe_ler_credencial(text) to service_role;
grant execute on function public.dfe_remover_credencial(text, uuid) to service_role;
grant execute on function public.dfe_confere_agendamento(text) to service_role;

-- ---------------------------------------------------------------------------------------------
-- Processamento: documentos pendentes → cards.

-- Comentário automático no card (cancelamento, carta de correção).
create or replace function public.dfe_comentar(p_nota_id bigint, p_msg text)
 returns void
 language sql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
  insert into public.nota_comentarios (nota_id, autor_id, mensagem) values (p_nota_id, auth.uid(), p_msg);
$function$;
revoke all on function public.dfe_comentar(bigint, text) from public, anon, authenticated;

-- Chama rpc_importar_lote com um item e devolve a nota criada/encontrada (pela chave, ou número + fornecedor).
create or replace function public.dfe_criar_card(p_item jsonb)
 returns bigint
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare v_id bigint;
begin
  perform public.rpc_importar_lote(jsonb_build_array(p_item || jsonb_build_object('origem', 'nacional')));
  select n.id into v_id from public.notas n
   where regexp_replace(coalesce(n.chave_acesso, ''), '\D', '', 'g') = p_item->>'chaveAcesso'
   order by n.id limit 1;
  if v_id is null then
    select n.id into v_id from public.notas n
     where lower(n.numero) = lower(trim(p_item->>'numero')) and lower(n.fornecedor) = lower(trim(p_item->>'fornecedor'))
     order by n.id limit 1;
  end if;
  return v_id;
end;
$function$;
revoke all on function public.dfe_criar_card(jsonb) from public, anon, authenticated;

create or replace function public.rpc_dfe_processar(p_limite int default 300)
 returns jsonb
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare
  v_cfg public.dfe_config;
  d public.dfe_documentos;
  v_nota public.notas;
  v_id bigint;
  v_r jsonb;
  v_cte jsonb;
  v_alvo bigint;
  v_sit text;
  v_msg text;
  v_cnpj_toma text;
  v_ok int := 0;
  v_vinc int := 0;
  v_ign int := 0;
  v_err int := 0;
  v_anexar jsonb := '[]'::jsonb;
  v_restantes int;
  v_desc text;
begin
  perform public.exigir_permissao('importar');
  if not public.current_is_active() or public.papel_para_acao() not in ('admin', 'supervisor') then
    raise exception 'Apenas administradores e supervisores podem importar notas do Ambiente Nacional.' using errcode = '42501';
  end if;
  select * into v_cfg from public.dfe_config where id;

  -- NF-e e NFS-e antes dos CT-es: assim o CT-e já encontra a nota fiscal que transporta.
  for d in
    select * from public.dfe_documentos
     where situacao = 'pendente'
     order by case tipo when 'nfe' then 1 when 'nfse' then 2 else 3 end,
              case categoria when 'evento' then 2 else 1 end, id
     limit greatest(coalesce(p_limite, 300), 1)
  loop
    v_sit := null; v_msg := null; v_id := null;
    begin
      -- ---------------------------------------------------------------- eventos
      if d.categoria = 'evento' then
        select n.* into v_nota from public.notas n
         where regexp_replace(coalesce(n.chave_acesso, ''), '\D', '', 'g') = d.chave
            or (d.tipo = 'cte' and n.frete_cte_chave = d.chave)
         order by n.id limit 1;
        if not found then
          v_sit := 'ignorado'; v_msg := 'Evento de documento que não está no Controle de Notas.';
        elsif coalesce(d.dados->>'tpEvento', '') in ('110111', '110112', 'e101101', 'e105102', '101101', '105102') then
          perform public.dfe_comentar(v_nota.id, '⚠️ Ambiente Nacional: ' || upper(d.tipo) || ' ' || coalesce(d.numero, d.chave)
            || ' CANCELADA pelo emitente' || case when coalesce(d.dados->>'dhEvento', '') ~ '^\d{4}-\d{2}-\d{2}T'
                    then ' em ' || to_char((d.dados->>'dhEvento')::timestamptz at time zone 'America/Belem', 'DD/MM/YYYY HH24:MI') else '' end
            || coalesce(' — ' || nullif(d.dados->>'justificativa', ''), '') || '.');
          v_sit := 'vinculado'; v_id := v_nota.id; v_msg := 'Cancelamento registrado como comentário no card.';
        elsif coalesce(d.dados->>'tpEvento', '') = '110110' then
          perform public.dfe_comentar(v_nota.id, '✏️ Ambiente Nacional: carta de correção da ' || upper(d.tipo) || ' ' || coalesce(d.numero, d.chave)
            || coalesce(': ' || nullif(d.dados->>'correcao', ''), '.'));
          v_sit := 'vinculado'; v_id := v_nota.id; v_msg := 'Carta de correção registrada como comentário no card.';
        else
          v_sit := 'ignorado'; v_msg := 'Evento ' || coalesce(d.evento, d.dados->>'tpEvento', '') || ' — só informativo.';
        end if;

      -- ---------------------------------------------------------------- NF-e / NFS-e
      elsif d.tipo in ('nfe', 'nfse') then
        if d.chave is null or d.numero is null then
          v_sit := 'ignorado'; v_msg := 'Documento sem chave/número.';
        elsif d.tipo = 'nfe' and d.dados->>'tpNF' = '0' then
          v_sit := 'ignorado'; v_msg := 'NF-e de entrada emitida pelo próprio fornecedor (tipo 0).';
        elsif d.tipo = 'nfe' and d.dados->>'cSit' in ('2', '3') then
          v_sit := 'ignorado'; v_msg := case d.dados->>'cSit' when '3' then 'NF-e cancelada.' else 'NF-e denegada.' end;
        elsif d.cnpj_destinatario is not null and d.cnpj_destinatario <> d.cnpj_interessado then
          v_sit := 'ignorado';
          v_msg := case when d.cnpj_emitente = d.cnpj_interessado then 'Emitida pela própria empresa.'
                        else 'A empresa não é a destinatária/tomadora (consta como transportadora ou autorizada).' end;
        else
          select n.id into v_id from public.notas n
           where regexp_replace(coalesce(n.chave_acesso, ''), '\D', '', 'g') = d.chave order by n.id limit 1;
          if v_id is not null then
            v_sit := 'vinculado'; v_msg := 'Já estava no Controle de Notas.';
          elsif d.data_emissao is not null and d.data_emissao < v_cfg.data_inicio then
            v_sit := 'ignorado'; v_msg := 'Emitida antes da data de início da importação (' || to_char(v_cfg.data_inicio, 'DD/MM/YYYY') || ').';
          else
            v_desc := case d.tipo when 'nfse' then 'NFS-e importada do Ambiente Nacional (nfse.gov.br).'
                                  else 'NF-e importada do Ambiente Nacional (SEFAZ).' end
              || coalesce(' Natureza da operação: ' || nullif(d.dados->>'natOp', '') || '.', '')
              || coalesce(' Serviço: ' || left(nullif(d.dados->>'servico', ''), 300) || '.', '')
              || coalesce(' Valor líquido: R$ ' || replace(to_char(nullif(d.dados->>'valorLiquido', '')::numeric, 'FM999999990.00'), '.', ',') || '.', '')
              || case when d.categoria = 'resumo' then ' (resumo — o XML completo chega depois da manifestação do destinatário)' else '' end
              || ' Complete obra, vencimento, forma de pagamento e pedido de compras usando "Editar".';
            v_id := public.dfe_criar_card(jsonb_build_object(
              'numero', d.numero, 'fornecedor', coalesce(d.emitente, d.cnpj_emitente), 'valor', coalesce(d.valor, 0),
              'dataEmissao', d.data_emissao, 'chaveAcesso', d.chave, 'cnpjEmitente', d.cnpj_emitente,
              'destinatario', d.destinatario, 'cnpjDestinatario', coalesce(d.cnpj_destinatario, d.cnpj_interessado),
              'descricao', v_desc));
            if v_id is null then
              v_sit := 'erro'; v_msg := 'Não foi possível criar o card.';
            else
              v_sit := 'importado';
            end if;
          end if;
          if v_id is not null then
            -- completa o CNPJ do emitente (usado no vínculo com o CT-e)
            perform set_config('app.integracao', 'true', true);
            update public.notas set cnpj_emitente = d.cnpj_emitente
             where id = v_id and cnpj_emitente is null and d.cnpj_emitente is not null;
            perform set_config('app.integracao', '', true);
            if d.categoria = 'documento' and d.xml is not null then
              v_anexar := v_anexar || jsonb_build_object('notaId', v_id, 'docId', d.id, 'categoria', 'nota');
            end if;
          end if;
        end if;

      -- ---------------------------------------------------------------- CT-e
      elsif d.tipo = 'cte' then
        v_cnpj_toma := nullif(d.dados->>'tomadorCnpj', '');
        v_cte := jsonb_build_object('chave', d.chave, 'numero', d.numero, 'serie', d.serie, 'emitente', d.emitente,
                                    'cnpjEmitente', d.cnpj_emitente, 'valor', d.valor, 'dataEmissao', d.data_emissao,
                                    'tomadorNome', d.dados->>'tomadorNome', 'tomadorCnpj', v_cnpj_toma,
                                    'nfeChaves', coalesce(d.dados->'nfeChaves', '[]'::jsonb), 'origem', 'ambiente_nacional');
        if d.categoria <> 'documento' or not public.chave_e_cte(d.chave) then
          v_sit := 'ignorado'; v_msg := 'Documento de CT-e sem o XML completo.';
        elsif v_cnpj_toma is null or not exists (select 1 from public.empresas e where e.cnpj = v_cnpj_toma) then
          v_sit := 'ignorado'; v_msg := 'O tomador do CT-e não é empresa do grupo' || coalesce(' (' || nullif(d.dados->>'tomadorNome', '') || ')', '') || '.';
        elsif d.dados->>'cSit' in ('2', '3') then
          v_sit := 'ignorado'; v_msg := 'CT-e cancelado/denegado.';
        else
          -- 1) já tratado: card próprio do CT-e ou nota com o frete ligado a ele
          select n.id into v_alvo from public.notas n
           where (public.chave_e_cte(n.chave_acesso) and regexp_replace(n.chave_acesso, '\D', '', 'g') = d.chave)
              or n.frete_cte_chave = d.chave
           order by (n.frete_cte_chave = d.chave) desc nulls last, n.id limit 1;
          -- 2) nota fiscal citada no CT-e (chave da NF-e, ou CNPJ do emitente + número)
          if v_alvo is null then
            select n.id into v_alvo from public.notas n
             where not public.chave_e_cte(n.chave_acesso)
               and (n.frete_cte_chave is null or n.frete_cte_chave = d.chave)
               and exists (select 1 from jsonb_array_elements_text(coalesce(d.dados->'nfeChaves', '[]'::jsonb)) k
                            where regexp_replace(coalesce(n.chave_acesso, ''), '\D', '', 'g') = k
                               or (length(regexp_replace(coalesce(n.chave_acesso, ''), '\D', '', 'g')) <> 44
                                   and regexp_replace(coalesce(n.cnpj_emitente, ''), '\D', '', 'g') = substr(k, 7, 14)
                                   and ltrim(regexp_replace(n.numero, '\D', '', 'g'), '0') = ltrim(substr(k, 26, 9), '0')))
             order by n.id limit 1;
          end if;
          -- 3) nota que informou o nº do CT-e no frete
          if v_alvo is null then
            begin
              v_r := public.rpc_vincular_ctes(jsonb_build_array(v_cte));
              if v_r->0->>'resultado' in ('vinculado', 'reaberto', 'vinculado_sem_reabrir', 'ja_vinculado') then
                v_alvo := (v_r->0->>'notaId')::bigint;
              end if;
            exception when others then
              v_alvo := null;
            end;
          end if;

          if v_alvo is not null then
            if d.data_emissao is not null and d.data_emissao < v_cfg.data_inicio
               and exists (select 1 from public.notas where id = v_alvo and status = 'concluido' and frete_cte_chave is null) then
              v_sit := 'ignorado'; v_msg := 'Emitido antes da data de início da importação; a nota fiscal já estava concluída.';
            else
              v_r := public.rpc_analisar_cte_xml(v_alvo, v_cte);
              v_id := v_alvo; v_sit := 'vinculado';
              v_msg := 'CT-e gravado no frete da(s) NF ' || coalesce((select string_agg(x->>'numeroNota', ', ') from jsonb_array_elements(v_r->'vinculadas') x), '—') || '.';
              v_anexar := v_anexar || coalesce((select jsonb_agg(jsonb_build_object('notaId', (x->>'id')::bigint, 'docId', d.id, 'categoria', 'frete'))
                                                  from jsonb_array_elements(v_r->'vinculadas') x), '[]'::jsonb);
              if public.chave_e_cte((select chave_acesso from public.notas where id = v_alvo)) then
                v_anexar := v_anexar || jsonb_build_object('notaId', v_alvo, 'docId', d.id, 'categoria', 'nota');
              end if;
            end if;
          elsif d.data_emissao is not null and d.data_emissao < v_cfg.data_inicio then
            v_sit := 'ignorado'; v_msg := 'Emitido antes da data de início da importação (' || to_char(v_cfg.data_inicio, 'DD/MM/YYYY') || ').';
          else
            -- 4) sem nota correspondente: card próprio do CT-e
            v_id := public.dfe_criar_card(jsonb_build_object(
              'numero', coalesce(d.numero, d.chave), 'fornecedor', coalesce(d.emitente, d.cnpj_emitente), 'valor', coalesce(d.valor, 0),
              'dataEmissao', d.data_emissao, 'chaveAcesso', d.chave, 'cnpjEmitente', d.cnpj_emitente,
              'destinatario', d.dados->>'tomadorNome', 'cnpjDestinatario', v_cnpj_toma,
              'descricao', 'CT-e importado do Ambiente Nacional (SEFAZ) sem nota fiscal correspondente no Controle de Notas'
                || case when jsonb_array_length(coalesce(d.dados->'nfeChaves', '[]'::jsonb)) > 0
                        then ' — transporta a(s) NF-e ' || (select string_agg(ltrim(substr(k, 26, 9), '0'), ', ') from jsonb_array_elements_text(d.dados->'nfeChaves') k) || '.'
                        else '.' end));
            if v_id is null then
              v_sit := 'erro'; v_msg := 'Não foi possível criar o card do CT-e.';
            else
              perform public.rpc_analisar_cte_xml(v_id, v_cte);
              v_sit := 'importado'; v_msg := 'Card próprio do CT-e (nenhuma nota fiscal correspondente).';
              v_anexar := v_anexar || jsonb_build_object('notaId', v_id, 'docId', d.id, 'categoria', 'nota');
            end if;
          end if;
        end if;
      end if;
    exception when others then
      v_sit := 'erro'; v_msg := left(sqlerrm, 500); v_id := null;
    end;

    update public.dfe_documentos set situacao = v_sit, mensagem = v_msg, nota_id = v_id, processado_em = now() where id = d.id;
    case v_sit when 'importado' then v_ok := v_ok + 1; when 'vinculado' then v_vinc := v_vinc + 1;
               when 'erro' then v_err := v_err + 1; else v_ign := v_ign + 1; end case;
  end loop;

  select count(*) into v_restantes from public.dfe_documentos where situacao = 'pendente';
  return jsonb_build_object('importados', v_ok, 'vinculados', v_vinc, 'ignorados', v_ign, 'erros', v_err,
                            'restantes', v_restantes, 'anexar', v_anexar);
end;
$function$;
revoke all on function public.rpc_dfe_processar(int) from public, anon;
grant execute on function public.rpc_dfe_processar(int) to authenticated;

-- Busca automática: grava em nome do usuário que ligou o agendamento (só service_role).
create or replace function public.dfe_processar_agendado(p_limite int default 300)
 returns jsonb
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare v_user uuid;
begin
  select executar_como into v_user from public.dfe_config where id and busca_automatica;
  if v_user is null or not exists (select 1 from public.profiles where id = v_user and active) then
    raise exception 'Busca automática desligada ou sem usuário ativo responsável.' using errcode = '42501';
  end if;
  perform set_config('request.jwt.claim.sub', v_user::text, true);
  perform set_config('request.jwt.claims', jsonb_build_object('sub', v_user, 'role', 'authenticated')::text, true);
  return public.rpc_dfe_processar(p_limite);
end;
$function$;
revoke all on function public.dfe_processar_agendado(int) from public, anon, authenticated;
grant execute on function public.dfe_processar_agendado(int) to service_role;

-- ---------------------------------------------------------------------------------------------
-- Tela: painel, configuração e reprocessamento.
create or replace function public.rpc_dfe_painel()
 returns jsonb
 language plpgsql
 stable
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
begin
  perform public.exigir_permissao('importar');
  return jsonb_build_object(
    'config', (select jsonb_build_object('dataInicio', c.data_inicio, 'buscaAutomatica', c.busca_automatica,
                                         'executarComo', (select name from public.profiles where id = c.executar_como),
                                         'atualizadoEm', c.atualizado_em)
                 from public.dfe_config c where c.id),
    'empresas', (select coalesce(jsonb_agg(jsonb_build_object(
        'cnpj', e.cnpj, 'razaoSocial', e.razao_social,
        'certificado', case when c.cnpj is null then null else jsonb_build_object(
          'titular', c.titular, 'cnpjCertificado', c.cnpj_certificado, 'validade', c.validade, 'uf', c.uf,
          'tipos', to_jsonb(c.tipos), 'ativo', c.ativo, 'atualizadoEm', c.atualizado_em) end,
        'controle', (select coalesce(jsonb_object_agg(k.tipo, jsonb_build_object(
            'ultNsu', k.ult_nsu, 'maxNsu', k.max_nsu, 'ultimaConsulta', k.ultima_consulta,
            'proximaConsulta', k.proxima_consulta, 'status', k.ultimo_status, 'mensagem', k.ultima_mensagem)), '{}'::jsonb)
           from public.dfe_controle k where k.cnpj = e.cnpj)
      ) order by e.razao_social), '[]'::jsonb)
      from public.empresas e left join public.dfe_certificados c on c.cnpj = e.cnpj),
    'resumo', (select coalesce(jsonb_object_agg(situacao, n), '{}'::jsonb)
                 from (select situacao, count(*) n from public.dfe_documentos group by situacao) s),
    'documentos', (select coalesce(jsonb_agg(jsonb_build_object(
        'id', d.id, 'tipo', d.tipo, 'categoria', d.categoria, 'cnpjInteressado', d.cnpj_interessado,
        'chave', d.chave, 'numero', d.numero, 'emitente', d.emitente, 'valor', d.valor, 'dataEmissao', d.data_emissao,
        'evento', d.evento, 'situacao', d.situacao, 'mensagem', d.mensagem, 'notaId', d.nota_id,
        'recebidoEm', d.recebido_em) order by d.id desc), '[]'::jsonb)
      from (select * from public.dfe_documentos order by id desc limit 200) d)
  );
end;
$function$;
revoke all on function public.rpc_dfe_painel() from public, anon;
grant execute on function public.rpc_dfe_painel() to authenticated;

create or replace function public.rpc_dfe_config(p_data_inicio date, p_busca_automatica boolean)
 returns void
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
begin
  if not public.current_is_active() or public."current_role"() <> 'admin' then
    raise exception 'Apenas administradores alteram a importação do Ambiente Nacional.' using errcode = '42501';
  end if;
  update public.dfe_config set
    data_inicio = coalesce(p_data_inicio, data_inicio),
    busca_automatica = coalesce(p_busca_automatica, busca_automatica),
    -- a busca automática grava os cards em nome de quem a ligou
    executar_como = case when coalesce(p_busca_automatica, busca_automatica) and (not busca_automatica or executar_como is null)
                         then auth.uid() else executar_como end,
    atualizado_por = auth.uid(), atualizado_em = now()
  where id;
  perform public.registrar_auditoria('dfe_config_alterada', 'configuracao', null,
    jsonb_build_object('dataInicio', p_data_inicio, 'buscaAutomatica', p_busca_automatica));
end;
$function$;
revoke all on function public.rpc_dfe_config(date, boolean) from public, anon;
grant execute on function public.rpc_dfe_config(date, boolean) to authenticated;

-- Volta para "pendente" documentos com erro/ignorados (ex.: depois de mudar a data de início).
create or replace function public.rpc_dfe_reprocessar(p_ids bigint[])
 returns int
 language plpgsql
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare v_n int;
begin
  perform public.exigir_permissao('importar');
  if public.papel_para_acao() not in ('admin', 'supervisor') then
    raise exception 'Você não tem permissão para executar esta ação.' using errcode = '42501';
  end if;
  update public.dfe_documentos set situacao = 'pendente', mensagem = null, processado_em = null
   where id = any (p_ids) and situacao in ('erro', 'ignorado');
  get diagnostics v_n = row_count;
  return v_n;
end;
$function$;
revoke all on function public.rpc_dfe_reprocessar(bigint[]) from public, anon;
grant execute on function public.rpc_dfe_reprocessar(bigint[]) to authenticated;
