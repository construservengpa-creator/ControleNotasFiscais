// Importação das notas fiscais do Ambiente Nacional: NF-e e CT-e (Distribuição DF-e da SEFAZ / AN)
// e NFS-e (ADN — nfse.gov.br), com o certificado A1 de cada empresa.
//
// Ações (POST JSON):
//   { acao: "salvar_certificado", cnpj, uf, tipos, pfxBase64, senha }  — administrador
//   { acao: "remover_certificado", cnpj }                              — administrador
//   { acao: "buscar", cnpj? }   — quem tem a permissão "importar": consulta o Ambiente Nacional e
//                                  transforma os documentos em cards (rpc_dfe_processar, em nome do usuário)
//   { acao: "agendado" }        — chamada do pg_cron, com o cabeçalho x-dfe-agendamento (segredo no Vault);
//                                  grava em nome do usuário que ligou a busca automática
//
// SQL: supabase/migrations/20261202_importar_ambiente_nacional.sql (tabelas dfe_*, RPCs).
// Publicada no projeto Supabase qjmqburjyqlgwjihvlgp (Estoque, schema controle_notas) com verify_jwt = false: o agendamento não tem
// login; o token do usuário é conferido aqui.
// NF-e e CT-e usam um cliente TLS próprio (tls.ts): a SEFAZ pede o certificado por renegociação TLS e
// não aceita as cifras do TLS do runtime. Secret opcional: DFE_CA_PEM (raízes extras, em PEM).
import { createClient, type SupabaseClient } from "jsr:@supabase/supabase-js@2";
import { abrirPfx, type Credencial } from "./certificado.ts";
import { consultarAdn, consultarSefaz, encerrarConexoes, inicioAdn, iniciarExecucao, type Lote } from "./distribuicao.ts";
import { type Documento, interpretarCTe, interpretarNFe, interpretarNFSe } from "./leitura.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const ANON = Deno.env.get("SUPABASE_ANON_KEY")!;
const SERVICE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const ANEXO_BUCKET = "notas-anexos";
const TEMPO_MAXIMO_MS = 110_000;   // para de abrir consultas novas depois disso (limite da Edge Function)
const LOTES_POR_CONSULTA = 40;      // no máximo 40 × 50 documentos por empresa/ambiente em cada execução
// A Edge Function tem só ~2 s de CPU por execução: ler (descompactar e interpretar) cada documento custa
// ~0,4 ms. Passado este total, as consultas param e continuam na próxima execução (botão ou agendamento).
const DOCUMENTOS_POR_EXECUCAO = 1000;
const TIPOS = ["nfe", "cte", "nfse"] as const;
type Tipo = typeof TIPOS[number];

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, content-type, apikey, x-client-info, x-dfe-agendamento",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });
const falha = (contexto: string, e: unknown) => {
  console.error(contexto, e);
  return json({ error: "Erro interno na importação do Ambiente Nacional (" + contexto + "). Tente de novo ou avise o administrador." }, 500);
};
const msgErro = (e: unknown) => (e instanceof Error ? e.message : String(e)).slice(0, 300);

class ErroUsuario extends Error {}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Use POST." }, 405);
  const admin = createClient(SUPABASE_URL, SERVICE, { db: { schema: "controle_notas" }, auth: { persistSession: false } });

  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: "JSON inválido." }, 400); }
  const acao = String(body.acao ?? "");

  iniciarExecucao();
  try {
    // ---------------------------------------------------------------- agendamento (pg_cron)
    if (acao === "agendado") {
      const segredo = req.headers.get("x-dfe-agendamento") ?? "";
      const { data: ok } = await admin.rpc("dfe_confere_agendamento", { p_segredo: segredo });
      if (!ok) return json({ error: "Não autorizado." }, 401);
      const { data: cfg } = await admin.from("dfe_config").select("busca_automatica, executar_como").eq("id", true).single();
      if (!cfg?.busca_automatica) return json({ ok: true, mensagem: "Busca automática desligada." });
      const chamar = (lim: number) => admin.rpc("dfe_processar_agendado", { p_limite: lim });
      // primeiro os documentos que ficaram pendentes de uma execução interrompida
      const anterior = await processar(admin, chamar, cfg.executar_como);
      const consultas = await buscarTudo(admin, null, false);
      const processamento = somar(anterior, await processar(admin, chamar, cfg.executar_como));
      return json({ consultas, processamento });
    }

    // ---------------------------------------------------------------- usuário logado
    const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    if (!token) return json({ error: "Faça login novamente." }, 401);
    const { data: u, error: uErr } = await admin.auth.getUser(token);
    if (uErr || !u?.user) return json({ error: "Login inválido ou expirado." }, 401);
    const { data: perfil } = await admin.from("profiles").select("id, name, role, active").eq("id", u.user.id).single();
    if (!perfil?.active) return json({ error: "Usuário inativo." }, 403);
    const usuario = createClient(SUPABASE_URL, ANON, {
      db: { schema: "controle_notas" },
      auth: { persistSession: false },
      global: { headers: { Authorization: `Bearer ${token}` } },
    });

    if (acao === "salvar_certificado" || acao === "remover_certificado") {
      if (perfil.role !== "admin") return json({ error: "Apenas administradores gerenciam os certificados." }, 403);
      const cnpj = String(body.cnpj ?? "").replace(/\D/g, "");
      if (!/^\d{14}$/.test(cnpj)) return json({ error: "CNPJ inválido." }, 400);
      if (acao === "remover_certificado") {
        const { error } = await admin.rpc("dfe_remover_credencial", { p_cnpj: cnpj, p_usuario: perfil.id });
        if (error) return falha("remoção do certificado", error);
        return json({ ok: true });
      }
      const pfx = String(body.pfxBase64 ?? "");
      const senha = String(body.senha ?? "");
      if (!pfx) return json({ error: "Selecione o arquivo do certificado (.pfx)." }, 400);
      if (pfx.length > 200_000) return json({ error: "Arquivo grande demais para um certificado A1." }, 400);
      const uf = /^\d{2}$/.test(String(body.uf ?? "")) ? String(body.uf) : "15";
      const tipos = (Array.isArray(body.tipos) ? body.tipos : TIPOS).map(String).filter((t) => (TIPOS as readonly string[]).includes(t));
      let cred: Credencial;
      try { cred = abrirPfx(pfx, senha); } catch (e) { return json({ error: msgErro(e) }, 400); }
      if (cred.validade.getTime() < Date.now()) return json({ error: `Certificado vencido em ${cred.validade.toLocaleDateString("pt-BR")}.` }, 400);
      const avisos: string[] = [];
      if (cred.cnpj && cred.cnpj.slice(0, 8) !== cnpj.slice(0, 8)) {
        avisos.push(`O certificado é do CNPJ ${cred.cnpj}, de outra empresa: a SEFAZ só entrega as NF-e/CT-e se o certificado for da própria empresa (mesma raiz de CNPJ).`);
      }
      const { error } = await admin.rpc("dfe_salvar_credencial", {
        p_cnpj: cnpj, p_uf: uf, p_tipos: tipos.length ? tipos : [...TIPOS], p_pfx_base64: pfx, p_senha: senha,
        p_titular: cred.titular, p_cnpj_certificado: cred.cnpj, p_validade: cred.validade.toISOString(), p_usuario: perfil.id,
      });
      if (error) return falha("gravação do certificado", error);
      return json({ ok: true, titular: cred.titular, cnpjCertificado: cred.cnpj, validade: cred.validade, avisos });
    }

    if (acao === "buscar") {
      const { data: pode } = await usuario.rpc("tem_permissao", { p_chave: "importar" });
      if (!pode || !["admin", "supervisor", "operador"].includes(perfil.role)) {
        return json({ error: "Seu perfil não tem permissão para importar notas." }, 403);
      }
      const cnpj = body.cnpj ? String(body.cnpj).replace(/\D/g, "") : null;
      const chamar = (lim: number) => usuario.rpc("rpc_dfe_processar", { p_limite: lim });
      const anterior = await processar(admin, chamar, perfil.id);
      const consultas = await buscarTudo(admin, cnpj, true);
      const processamento = somar(anterior, await processar(admin, chamar, perfil.id));
      return json({ consultas, processamento });
    }

    return json({ error: "Ação desconhecida." }, 400);
  } catch (e) {
    if (e instanceof ErroUsuario) return json({ error: e.message }, 400);
    return falha(acao || "requisição", e);
  } finally {
    encerrarConexoes();
  }
});

// ------------------------------------------------------------------------------------------------
// Consulta o Ambiente Nacional para todas as empresas com certificado (ou só uma) e grava os documentos.
type ResultadoConsulta = { cnpj: string; tipo: Tipo; novos: number; status: string; mensagem: string; erro: boolean; adiado?: boolean };

async function buscarTudo(admin: SupabaseClient, soCnpj: string | null, _manual: boolean): Promise<ResultadoConsulta[]> {
  const inicio = Date.now();
  let q = admin.from("dfe_certificados").select("cnpj, uf, tipos, validade").eq("ativo", true);
  if (soCnpj) q = q.eq("cnpj", soCnpj);
  const { data: certs, error } = await q;
  if (error) throw error;
  if (!certs?.length) throw new ErroUsuario(soCnpj ? "Esta empresa não tem certificado cadastrado." : "Nenhuma empresa tem certificado cadastrado para a importação.");

  const { data: cfg } = await admin.from("dfe_config").select("data_inicio").eq("id", true).maybeSingle();
  const dataInicio: string | null = cfg?.data_inicio ?? null;
  const resultados: ResultadoConsulta[] = [];
  const orcamento = { documentos: 0 };
  for (const c of certs) {
    const { data: cr, error: crErr } = await admin.rpc("dfe_ler_credencial", { p_cnpj: c.cnpj }).single();
    // deno-lint-ignore no-explicit-any
    const credBanco = cr as any;
    let cred: Credencial | null = null;
    let erroCred = "";
    if (crErr || !credBanco?.pfx_base64) erroCred = "Certificado não encontrado no Vault.";
    else {
      try { cred = abrirPfx(credBanco.pfx_base64, credBanco.senha ?? ""); } catch (e) { erroCred = msgErro(e); }
      if (cred && cred.validade.getTime() < Date.now()) erroCred = `Certificado vencido em ${cred.validade.toLocaleDateString("pt-BR")}.`;
    }
    for (const tipo of TIPOS) {
      if (!(c.tipos ?? TIPOS).includes(tipo)) continue;
      if (!cred) {
        resultados.push({ cnpj: c.cnpj, tipo, novos: 0, status: "certificado", mensagem: erroCred, erro: true });
        await gravarControle(admin, c.cnpj, tipo, { ultimo_status: "certificado", ultima_mensagem: erroCred, ultima_consulta: new Date().toISOString() });
        continue;
      }
      if (Date.now() - inicio > TEMPO_MAXIMO_MS || orcamento.documentos >= DOCUMENTOS_POR_EXECUCAO) {
        resultados.push({ cnpj: c.cnpj, tipo, novos: 0, status: "limite", mensagem: "Fica para a próxima execução (limite de documentos por execução).", erro: false, adiado: true });
        continue;
      }
      resultados.push(await consultarEmpresa(admin, cred, c.cnpj, credBanco.uf ?? c.uf ?? "15", tipo, inicio, orcamento, dataInicio));
    }
  }
  return resultados;
}

async function gravarControle(admin: SupabaseClient, cnpj: string, tipo: Tipo, campos: Record<string, unknown>) {
  const { error } = await admin.from("dfe_controle").upsert({ cnpj, tipo, ...campos }, { onConflict: "cnpj,tipo" });
  if (error) console.error("dfe_controle", error);
}

async function consultarEmpresa(admin: SupabaseClient, cred: Credencial, cnpj: string, uf: string, tipo: Tipo, inicio: number, orcamento: { documentos: number }, dataInicio: string | null): Promise<ResultadoConsulta> {
  const { data: ctl } = await admin.from("dfe_controle").select("*").eq("cnpj", cnpj).eq("tipo", tipo).maybeSingle();
  // A SEFAZ bloqueia (erro 656) quem consulta de novo antes de 1 hora depois de chegar ao fim — vale também para o botão.
  if (ctl?.proxima_consulta && new Date(ctl.proxima_consulta).getTime() > Date.now()) {
    const hora = new Date(ctl.proxima_consulta).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit", timeZone: "America/Belem" });
    return { cnpj, tipo, novos: 0, status: ctl.ultimo_status ?? "", mensagem: `Sem documentos novos na última consulta; próxima consulta liberada às ${hora}.`, erro: false, adiado: true };
  }
  let ult = Number(ctl?.ult_nsu ?? 0);
  let novos = 0;
  let lote: Lote | null = null;
  try {
    // NFS-e: o ADN entrega desde a primeira nota da empresa; pula o que é anterior à data de início
    if (tipo === "nfse" && dataInicio) {
      const pular = await inicioAdn(cred, cnpj, ult, dataInicio);
      if (pular !== null) {
        ult = pular;
        await gravarControle(admin, cnpj, tipo, { ult_nsu: ult });
      }
    }
    for (let i = 0; i < LOTES_POR_CONSULTA; i++) {
      lote = tipo === "nfse" ? await consultarAdn(cred, cnpj, ult) : await consultarSefaz(tipo, cred, uf, cnpj, ult);
      novos += await gravarDocumentos(admin, tipo, cnpj, lote, dataInicio);
      orcamento.documentos += lote.docs.length;
      ult = lote.ultNsu;
      await gravarControle(admin, cnpj, tipo, {
        ult_nsu: ult, max_nsu: lote.maxNsu, ultima_consulta: new Date().toISOString(),
        ultimo_status: lote.status, ultima_mensagem: lote.mensagem,
        proxima_consulta: lote.fim ? new Date(Date.now() + lote.esperarMinutos * 60_000).toISOString() : null,
      });
      if (lote.fim || Date.now() - inicio > TEMPO_MAXIMO_MS || orcamento.documentos >= DOCUMENTOS_POR_EXECUCAO) break;
    }
  } catch (e) {
    const mensagem = "Falha na conexão: " + msgErro(e);
    console.error("consulta", tipo, cnpj, e);
    await gravarControle(admin, cnpj, tipo, {
      ult_nsu: ult, ultima_consulta: new Date().toISOString(), ultimo_status: "conexao", ultima_mensagem: mensagem,
      proxima_consulta: new Date(Date.now() + 15 * 60_000).toISOString(),
    });
    return { cnpj, tipo, novos, status: "conexao", mensagem, erro: true };
  }
  return { cnpj, tipo, novos, status: lote?.status ?? "", mensagem: lote?.mensagem ?? "", erro: !!lote?.erro };
}

// Documentos emitidos antes da data de início não são guardados (eventos, sem data de emissão, sempre são).
async function gravarDocumentos(admin: SupabaseClient, tipo: Tipo, cnpj: string, lote: Lote, dataInicio: string | null): Promise<number> {
  if (!lote.docs.length) return 0;
  const todas = lote.docs.map((d) => {
    let info: Documento;
    try {
      info = tipo === "nfe" ? interpretarNFe(d.schema, d.xml)
        : tipo === "cte" ? interpretarCTe(d.schema, d.xml)
        : interpretarNFSe(d.tipoDocumento ?? d.schema, d.xml);
    } catch (e) {
      console.error("leitura", tipo, d.nsu, e);
      info = { categoria: "outro", chave: d.chave ?? null, numero: null, serie: null, emitente: null, cnpjEmitente: null, destinatario: null, cnpjDestinatario: null, valor: null, dataEmissao: null, evento: null, dados: { erroLeitura: msgErro(e) } };
    }
    return {
      tipo, cnpj_interessado: cnpj, nsu: d.nsu, schema: d.schema, categoria: info.categoria,
      chave: info.chave ?? (d.chave ? d.chave.replace(/\D/g, "") : null), numero: info.numero, serie: info.serie,
      emitente: info.emitente, cnpj_emitente: info.cnpjEmitente, destinatario: info.destinatario,
      cnpj_destinatario: info.cnpjDestinatario, valor: info.valor, data_emissao: info.dataEmissao,
      evento: info.evento, dados: info.dados, xml: d.xml,
      situacao: info.categoria === "outro" ? "ignorado" : "pendente",
      mensagem: info.categoria === "outro" ? "Tipo de documento não tratado (" + d.schema + ")." : null,
    };
  });
  const linhas = dataInicio ? todas.filter((l) => !l.data_emissao || l.data_emissao >= dataInicio) : todas;
  if (!linhas.length) return 0;
  const { data, error } = await admin.from("dfe_documentos")
    .upsert(linhas, { onConflict: "tipo,cnpj_interessado,nsu", ignoreDuplicates: true }).select("id");
  if (error) throw error;
  return data?.length ?? 0;
}

// ------------------------------------------------------------------------------------------------
// Transforma os documentos pendentes em cards e anexa os XMLs.
type Resumo = { importados: number; vinculados: number; ignorados: number; erros: number; restantes: number; anexados: number };

async function processar(
  admin: SupabaseClient,
  // deno-lint-ignore no-explicit-any
  chamar: (limite: number) => PromiseLike<{ data: any; error: any }>,
  usuarioId: string | null,
): Promise<Resumo> {
  const total: Resumo = { importados: 0, vinculados: 0, ignorados: 0, erros: 0, restantes: 0, anexados: 0 };
  for (let rodada = 0; rodada < 10; rodada++) {
    const { data, error } = await chamar(300);
    if (error) {
      if (error.code === "42501") throw new ErroUsuario(error.message);
      throw error;
    }
    total.importados += data.importados; total.vinculados += data.vinculados;
    total.ignorados += data.ignorados; total.erros += data.erros; total.restantes = data.restantes;
    total.anexados += await anexarXmls(admin, data.anexar ?? [], usuarioId);
    if (!data.restantes || data.importados + data.vinculados + data.ignorados + data.erros === 0) break;
  }
  return total;
}

function somar(a: Resumo, b: Resumo): Resumo {
  return {
    importados: a.importados + b.importados, vinculados: a.vinculados + b.vinculados, ignorados: a.ignorados + b.ignorados,
    erros: a.erros + b.erros, restantes: b.restantes, anexados: a.anexados + b.anexados,
  };
}

async function anexarXmls(admin: SupabaseClient, itens: { notaId: number; docId: number; categoria: string }[], usuarioId: string | null): Promise<number> {
  let n = 0;
  const vistos = new Set<string>();
  for (const it of itens) {
    const k = it.notaId + ":" + it.docId;
    if (vistos.has(k)) continue;
    vistos.add(k);
    try {
      const { data: d } = await admin.from("dfe_documentos").select("tipo, chave, numero, xml").eq("id", it.docId).single();
      if (!d?.xml) continue;
      const nome = `${d.tipo === "cte" ? "CT-e" : d.tipo === "nfse" ? "NFS-e" : "NF-e"} ${d.numero ?? ""} ${d.chave ?? ""}.xml`.replace(/\s+/g, " ").trim();
      const { data: ja } = await admin.from("anexos").select("id").eq("nota_id", it.notaId).eq("nome_original", nome).limit(1);
      if (ja?.length) continue;
      const bytes = new TextEncoder().encode(d.xml);
      const caminho = `nota_${it.notaId}/${Date.now()}_${Math.random().toString(36).slice(2)}.xml`;
      const { error: upErr } = await admin.storage.from(ANEXO_BUCKET).upload(caminho, bytes, { contentType: "application/xml", upsert: false });
      if (upErr) { console.error("upload", upErr); continue; }
      const { error: insErr } = await admin.from("anexos").insert({
        nota_id: it.notaId, categoria: it.categoria === "frete" ? "frete" : "nota", nome_original: nome,
        mime_type: "application/xml", tamanho: bytes.length, storage_path: caminho, uploaded_by: usuarioId,
      });
      if (insErr) { console.error("anexo", insErr); await admin.storage.from(ANEXO_BUCKET).remove([caminho]); continue; }
      n++;
    } catch (e) {
      console.error("anexar", it, e);
    }
  }
  return n;
}
