-- Painel do Ambiente Nacional: os dados do certificado A1 (titular, CNPJ, validade, UF) só vão para o
-- administrador. Os demais recebem apenas os tipos cobertos, para saber se podem buscar.
-- Depende de 20261203_dfe_painel_filtros.sql.
create or replace function public.rpc_dfe_painel(
  p_tipo text default null,      -- 'nfe' | 'cte' | 'nfse' | null (todos)
  p_situacao text default null,  -- 'pendente' | 'importado' | 'vinculado' | 'ignorado' | 'erro' | null (todas)
  p_limite integer default 200   -- até 2000
)
 returns jsonb
 language plpgsql
 stable
 security definer
 set search_path to 'public', 'pg_temp'
as $function$
declare
  v_limite integer := least(greatest(coalesce(p_limite, 200), 1), 2000);
  v_admin boolean := public."current_role"() = 'admin';
begin
  perform public.exigir_permissao('importar');
  return jsonb_build_object(
    'config', (select jsonb_build_object('dataInicio', c.data_inicio, 'buscaAutomatica', c.busca_automatica,
                                         'executarComo', (select name from public.profiles where id = c.executar_como),
                                         'atualizadoEm', c.atualizado_em)
                 from public.dfe_config c where c.id),
    'empresas', (select coalesce(jsonb_agg(jsonb_build_object(
        'cnpj', e.cnpj, 'razaoSocial', e.razao_social,
        'certificado', case when c.cnpj is null then null
          when v_admin then jsonb_build_object(
            'titular', c.titular, 'cnpjCertificado', c.cnpj_certificado, 'validade', c.validade, 'uf', c.uf,
            'tipos', to_jsonb(c.tipos), 'ativo', c.ativo, 'atualizadoEm', c.atualizado_em)
          -- quem não é administrador só fica sabendo que há certificado e para quais tipos (botão "Buscar")
          else jsonb_build_object('tipos', to_jsonb(c.tipos), 'ativo', c.ativo) end,
        'controle', (select coalesce(jsonb_object_agg(k.tipo, jsonb_build_object(
            'ultNsu', k.ult_nsu, 'maxNsu', k.max_nsu, 'ultimaConsulta', k.ultima_consulta,
            'proximaConsulta', k.proxima_consulta, 'status', k.ultimo_status, 'mensagem', k.ultima_mensagem)), '{}'::jsonb)
           from public.dfe_controle k where k.cnpj = e.cnpj)
      ) order by e.razao_social), '[]'::jsonb)
      from public.empresas e left join public.dfe_certificados c on c.cnpj = e.cnpj),
    -- contagem por situação dentro do tipo escolhido, e por tipo dentro da situação escolhida
    'resumo', (select coalesce(jsonb_object_agg(situacao, n), '{}'::jsonb)
                 from (select situacao, count(*) n from public.dfe_documentos
                        where p_tipo is null or tipo = p_tipo group by situacao) s),
    'tipos', (select coalesce(jsonb_object_agg(tipo, n), '{}'::jsonb)
                from (select tipo, count(*) n from public.dfe_documentos
                       where p_situacao is null or situacao = p_situacao group by tipo) s),
    'total', (select count(*) from public.dfe_documentos
               where (p_tipo is null or tipo = p_tipo) and (p_situacao is null or situacao = p_situacao)),
    'limite', v_limite,
    'documentos', (select coalesce(jsonb_agg(jsonb_build_object(
        'id', d.id, 'tipo', d.tipo, 'categoria', d.categoria, 'cnpjInteressado', d.cnpj_interessado,
        'chave', d.chave, 'numero', d.numero, 'emitente', d.emitente, 'valor', d.valor, 'dataEmissao', d.data_emissao,
        'evento', d.evento, 'situacao', d.situacao, 'mensagem', d.mensagem, 'notaId', d.nota_id,
        'recebidoEm', d.recebido_em) order by d.id desc), '[]'::jsonb)
      from (select * from public.dfe_documentos
             where (p_tipo is null or tipo = p_tipo) and (p_situacao is null or situacao = p_situacao)
             order by id desc limit v_limite) d)
  );
end;
$function$;
revoke all on function public.rpc_dfe_painel(text, text, integer) from public, anon;
grant execute on function public.rpc_dfe_painel(text, text, integer) to authenticated;
