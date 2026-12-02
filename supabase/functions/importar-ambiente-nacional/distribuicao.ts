// Consultas de distribuição de documentos fiscais do Ambiente Nacional, com o certificado A1 (TLS mútuo).
//   NF-e:  NFeDistribuicaoDFe (SEFAZ / Ambiente Nacional) — SOAP 1.2, distNSU, até 50 documentos por chamada
//   CT-e:  CTeDistribuicaoDFe (SEFAZ / Ambiente Nacional) — SOAP 1.2, distNSU, até 50 documentos por chamada
//   NFS-e: ADN (Ambiente de Dados Nacional, nfse.gov.br) — REST, /contribuintes/DFe/{NSU}, lotes de até 50
import https from "node:https";
import type { Credencial } from "./certificado.ts";
import { achar, descompactarBase64, lerXml } from "./leitura.ts";

export const URLS = {
  nfe: "https://www1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx",
  cte: "https://www1.cte.fazenda.gov.br/CTeDistribuicaoDFe/CTeDistribuicaoDFe.asmx",
  nfse: "https://adn.nfse.gov.br/contribuintes/DFe",
};

// Cadeia ICP-Brasil (PEM) opcional, para quando o runtime não reconhece o certificado do servidor
// da SEFAZ/ADN ("unknown issuer"). Configure no secret DFE_CA_PEM da Edge Function.
const CA_EXTRA = (Deno.env.get("DFE_CA_PEM") || "").trim();
// "node" força o cliente node:https (no runtime do Supabase ele falhou com certificado de cliente —
// "Bad file descriptor"); o padrão é Deno.createHttpClient.
const MODO_TLS = (Deno.env.get("DFE_TLS_MODO") || "").trim();

type Resposta = { status: number; texto: string };

// deno-lint-ignore no-explicit-any
const D = Deno as any;
// deno-lint-ignore no-explicit-any
const clientes = new WeakMap<Credencial, any>();

function clienteDeno(cred: Credencial) {
  if (MODO_TLS === "node" || typeof D.createHttpClient !== "function") return null;
  if (clientes.has(cred)) return clientes.get(cred);
  // Os servidores da SEFAZ (IIS) recusam HTTP/2 ("endpoint requires HTTP/1.1"): só HTTP/1.1.
  const ca = { http1: true, http2: false, ...(CA_EXTRA ? { caCerts: [CA_EXTRA] } : {}) };
  let cliente;
  try {
    cliente = D.createHttpClient({ cert: cred.certPem, key: cred.keyPem, ...ca });
  } catch (_e) {
    // versões antigas do Deno usavam outros nomes
    cliente = D.createHttpClient({ certChain: cred.certPem, privateKey: cred.keyPem, ...ca });
  }
  clientes.set(cred, cliente);
  return cliente;
}

function requisicaoNode(url: string, init: { method: string; headers: Record<string, string>; body?: string }, cred: Credencial): Promise<Resposta> {
  return new Promise((resolve, reject) => {
    const req = https.request(url, {
      method: init.method, headers: init.headers, cert: cred.certPem, key: cred.keyPem,
      ...(CA_EXTRA ? { ca: CA_EXTRA } : {}),
    }, (res) => {
      const partes: Uint8Array[] = [];
      res.on("data", (c: Uint8Array) => partes.push(c));
      res.on("end", () => {
        const total = new Uint8Array(partes.reduce((n, p) => n + p.length, 0));
        let o = 0; for (const p of partes) { total.set(p, o); o += p.length; }
        resolve({ status: res.statusCode ?? 0, texto: new TextDecoder().decode(total) });
      });
      res.on("error", reject);
    });
    req.setTimeout(60_000, () => req.destroy(new Error("Tempo esgotado na conexão com " + new URL(url).host)));
    req.on("error", reject);
    if (init.body) req.write(init.body);
    req.end();
  });
}

export async function requisicao(url: string, init: { method: string; headers: Record<string, string>; body?: string }, cred: Credencial): Promise<Resposta> {
  const cliente = clienteDeno(cred);
  if (!cliente) return await requisicaoNode(url, init, cred);
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 60_000);
  try {
    const r = await fetch(url, { ...init, client: cliente, signal: ctrl.signal } as RequestInit);
    return { status: r.status, texto: await r.text() };
  } catch (e) {
    if (ctrl.signal.aborted) throw new Error("Tempo esgotado na conexão com " + new URL(url).host);
    // deno-lint-ignore no-explicit-any
    const causa = (e as any)?.cause?.message ?? (e as Error)?.message ?? String(e);
    throw new Error(`Falha na conexão com ${new URL(url).host}: ${causa}`);
  } finally {
    clearTimeout(t);
  }
}

export type DocRecebido = { nsu: number; schema: string; xml: string; tipoDocumento?: string; chave?: string };
export type Lote = {
  status: string;          // cStat (NF-e/CT-e) ou StatusProcessamento (NFS-e)
  mensagem: string;
  ultNsu: number;          // até onde foi lido
  maxNsu: number | null;   // maior NSU existente (NF-e/CT-e)
  docs: DocRecebido[];
  fim: boolean;            // nada mais a ler agora
  esperarMinutos: number;  // quanto esperar até a próxima consulta, quando fim
  erro: boolean;
};

// ------------------------------------------------------------------------------------- NF-e / CT-e (SOAP)
function envelope(tipo: "nfe" | "cte", uf: string, cnpj: string, ultNsu: number) {
  const nsu = String(ultNsu).padStart(15, "0");
  if (tipo === "nfe") {
    return `<?xml version="1.0" encoding="utf-8"?><soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body><nfeDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe"><nfeDadosMsg><distDFeInt xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.01"><tpAmb>1</tpAmb><cUFAutor>${uf}</cUFAutor><CNPJ>${cnpj}</CNPJ><distNSU><ultNSU>${nsu}</ultNSU></distNSU></distDFeInt></nfeDadosMsg></nfeDistDFeInteresse></soap12:Body></soap12:Envelope>`;
  }
  return `<?xml version="1.0" encoding="utf-8"?><soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body><cteDistDFeInteresse xmlns="http://www.portalfiscal.inf.br/cte/wsdl/CTeDistribuicaoDFe"><cteDadosMsg><distDFeInt xmlns="http://www.portalfiscal.inf.br/cte" versao="1.00"><tpAmb>1</tpAmb><cUFAutor>${uf}</cUFAutor><CNPJ>${cnpj}</CNPJ><distNSU><ultNSU>${nsu}</ultNSU></distNSU></distDFeInt></cteDadosMsg></cteDistDFeInteresse></soap12:Body></soap12:Envelope>`;
}

export async function consultarSefaz(tipo: "nfe" | "cte", cred: Credencial, uf: string, cnpj: string, ultNsu: number): Promise<Lote> {
  const acao = tipo === "nfe"
    ? "http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe/nfeDistDFeInteresse"
    : "http://www.portalfiscal.inf.br/cte/wsdl/CTeDistribuicaoDFe/cteDistDFeInteresse";
  const r = await requisicao(URLS[tipo], {
    method: "POST",
    headers: { "Content-Type": `application/soap+xml; charset=utf-8; action="${acao}"` },
    body: envelope(tipo, uf, cnpj, ultNsu),
  }, cred);
  const ret = r.texto ? achar(lerXml(r.texto), "retDistDFeInt") : undefined;
  if (!ret) {
    const falha = r.texto ? String(achar(lerXml(r.texto), "Text")?.["#text"] ?? achar(lerXml(r.texto), "Text") ?? "") : "";
    return { status: "HTTP " + r.status, mensagem: (falha || r.texto || "Resposta vazia").slice(0, 300), ultNsu, maxNsu: null, docs: [], fim: true, esperarMinutos: 15, erro: true };
  }
  const cStat = String(ret.cStat ?? "");
  const mensagem = String(ret.xMotivo ?? "");
  const novoUlt = Number(ret.ultNSU ?? ultNsu) || ultNsu;
  const maxNsu = ret.maxNSU !== undefined ? Number(ret.maxNSU) : null;
  const zips = ret.loteDistDFeInt?.docZip;
  const docs: DocRecebido[] = [];
  for (const z of zips === undefined ? [] : Array.isArray(zips) ? zips : [zips]) {
    const b64 = typeof z === "object" ? z["#text"] : z;
    if (!b64) continue;
    docs.push({ nsu: Number(z["@_NSU"]), schema: String(z["@_schema"] ?? ""), xml: await descompactarBase64(String(b64)) });
  }
  if (cStat === "138") {
    const fim = maxNsu !== null && novoUlt >= maxNsu;
    return { status: cStat, mensagem, ultNsu: novoUlt, maxNsu, docs, fim, esperarMinutos: fim ? 61 : 0, erro: false };
  }
  if (cStat === "137") return { status: cStat, mensagem, ultNsu: novoUlt, maxNsu, docs, fim: true, esperarMinutos: 61, erro: false };
  // 656 = consumo indevido: a SEFAZ bloqueia por 1 hora
  if (cStat === "656") return { status: cStat, mensagem, ultNsu: Math.max(novoUlt, ultNsu), maxNsu, docs, fim: true, esperarMinutos: 61, erro: true };
  return { status: cStat, mensagem, ultNsu, maxNsu, docs, fim: true, esperarMinutos: 30, erro: true };
}

// ------------------------------------------------------------------------------------- NFS-e (ADN)
export async function consultarAdn(cred: Credencial, cnpj: string, ultNsu: number): Promise<Lote> {
  // a consulta devolve os documentos a partir do NSU informado; repetir o último é inofensivo (o banco ignora repetidos)
  const url = `${URLS.nfse}/${ultNsu}?cnpjConsulta=${cnpj}&lote=true`;
  const r = await requisicao(url, { method: "GET", headers: { Accept: "application/json" } }, cred);
  // deno-lint-ignore no-explicit-any
  let corpo: any = null;
  try { corpo = r.texto ? JSON.parse(r.texto) : null; } catch (_e) { corpo = null; }
  const status = String(corpo?.StatusProcessamento ?? ("HTTP " + r.status));
  // deno-lint-ignore no-explicit-any
  const erros = (corpo?.Erros ?? []).map((e: any) => [e.Codigo, e.Descricao].filter(Boolean).join(" - ")).join("; ");
  if (r.status === 404 || status === "NENHUM_DOCUMENTO_LOCALIZADO") {
    return { status, mensagem: "Nenhum documento novo.", ultNsu, maxNsu: null, docs: [], fim: true, esperarMinutos: 30, erro: false };
  }
  if (r.status >= 400 || !corpo || status === "REJEICAO") {
    return { status, mensagem: (erros || r.texto || "Falha na consulta ao ADN").slice(0, 300), ultNsu, maxNsu: null, docs: [], fim: true, esperarMinutos: 30, erro: true };
  }
  const docs: DocRecebido[] = [];
  let maior = ultNsu;
  for (const d of corpo.LoteDFe ?? []) {
    const nsu = Number(d.NSU);
    if (!isFinite(nsu) || !d.ArquivoXml) continue;
    maior = Math.max(maior, nsu);
    docs.push({
      nsu, schema: String(d.TipoDocumento ?? "NFSE"), tipoDocumento: String(d.TipoDocumento ?? ""),
      chave: d.ChaveAcesso ? String(d.ChaveAcesso) : undefined, xml: await descompactarBase64(String(d.ArquivoXml)),
    });
  }
  const fim = (corpo.LoteDFe ?? []).length < 50;
  return { status, mensagem: docs.length + " documento(s).", ultNsu: maior, maxNsu: null, docs, fim, esperarMinutos: fim ? 15 : 0, erro: false };
}
