// Consultas de distribuição de documentos fiscais do Ambiente Nacional, com o certificado A1 (TLS mútuo).
//   NF-e:  NFeDistribuicaoDFe (SEFAZ / Ambiente Nacional) — SOAP 1.2, distNSU, até 50 documentos por chamada
//   CT-e:  CTeDistribuicaoDFe (SEFAZ / Ambiente Nacional) — SOAP 1.2, distNSU, até 50 documentos por chamada
//   NFS-e: ADN (Ambiente de Dados Nacional, nfse.gov.br) — REST, /contribuintes/DFe/{NSU}, lotes de até 50
import type { Credencial } from "./certificado.ts";
import { achar, descompactarBase64, lerXml } from "./leitura.ts";
import { ClienteHttps } from "./tls.ts";

export const URLS = {
  nfe: "https://www1.nfe.fazenda.gov.br/NFeDistribuicaoDFe/NFeDistribuicaoDFe.asmx",
  cte: "https://www1.cte.fazenda.gov.br/CTeDistribuicaoDFe/CTeDistribuicaoDFe.asmx",
  nfse: "https://adn.nfse.gov.br/contribuintes/DFe",
};

// Raiz da cadeia dos servidores da SEFAZ (www1.nfe / www1.cte: AC SERPRO AR46 OV TLS CA 2025 → GlobalSign
// Root R46, válida até 2046). Outras raízes podem ser acrescentadas no secret DFE_CA_PEM (PEM).
const GLOBALSIGN_ROOT_R46 = `-----BEGIN CERTIFICATE-----
MIIFWjCCA0KgAwIBAgISEdK7udcjGJ5AXwqdLdDfJWfRMA0GCSqGSIb3DQEBDAUA
MEYxCzAJBgNVBAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMRwwGgYD
VQQDExNHbG9iYWxTaWduIFJvb3QgUjQ2MB4XDTE5MDMyMDAwMDAwMFoXDTQ2MDMy
MDAwMDAwMFowRjELMAkGA1UEBhMCQkUxGTAXBgNVBAoTEEdsb2JhbFNpZ24gbnYt
c2ExHDAaBgNVBAMTE0dsb2JhbFNpZ24gUm9vdCBSNDYwggIiMA0GCSqGSIb3DQEB
AQUAA4ICDwAwggIKAoICAQCsrHQy6LNl5brtQyYdpokNRbopiLKkHWPd08EsCVeJ
OaFV6Wc0dwxu5FUdUiXSE2te4R2pt32JMl8Nnp8semNgQB+msLZ4j5lUlghYruQG
vGIFAha/r6gjA7aUD7xubMLL1aa7DOn2wQL7Id5m3RerdELv8HQvJfTqa1VbkNud
316HCkD7rRlr+/fKYIje2sGP1q7Vf9Q8g+7XFkyDRTNrJ9CG0Bwta/OrffGFqfUo
0q3v84RLHIf8E6M6cqJaESvWJ3En7YEtbWaBkoe0G1h6zD8K+kZPTXhc+CtI4wSE
y132tGqzZfxCnlEmIyDLPRT5ge1lFgBPGmSXZgjPjHvjK8Cd+RTyG/FWaha/LIWF
zXg4mutCagI0GIMXTpRW+LaCtfOW3T3zvn8gdz57GSNrLNRyc0NXfeD412lPFzYE
+cCQYDdF3uYM2HSNrpyibXRdQr4G9dlkbgIQrImwTDsHTUB+JMWKmIJ5jqSngiCN
I/onccnfxkF0oE32kRbcRoxfKWMxWXEM2G/CtjJ9++ZdU6Z+Ffy7dXxd7Pj2Fxzs
x2sZy/N78CsHpdlseVR2bJ0cpm4O6XkMqCNqo98bMDGfsVR7/mrLZqrcZdCinkqa
ByFrgY/bxFn63iLABJzjqls2k+g9vXqhnQt2sQvHnf3PmKgGwvgqo6GDoLclcqUC
4wIDAQABo0IwQDAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNV
HQ4EFgQUA1yrc4GHqMywptWU4jaWSf8FmSwwDQYJKoZIhvcNAQEMBQADggIBAHx4
7PYCLLtbfpIrXTncvtgdokIzTfnvpCo7RGkerNlFo048p9gkUbJUHJNOxO97k4Vg
JuoJSOD1u8fpaNK7ajFxzHmuEajwmf3lH7wvqMxX63bEIaZHU1VNaL8FpO7XJqti
2kM3S+LGteWygxk6x9PbTZ4IevPuzz5i+6zoYMzRx6Fcg0XERczzF2sUyQQCPtIk
pnnpHs6i58FZFZ8d4kuaPp92CC1r2LpXFNqD6v6MVenQTqnMdzGxRBF6XLE+0xRF
FRhiJBPSy03OXIPBNvIQtQ6IbbjhVp+J3pZmOUdkLG5NrmJ7v2B0GbhWrJKsFjLt
rWhV/pi60zTe9Mlhww6G9kuEYO4Ne7UyWHmRVSyBQ7N0H3qqJZ4d16GLuc1CLgSk
ZoNNiTW2bKg2SnkheCLQQrzRQDGQob4Ez8pn7fXwgNNgyYMqIgXQBztSvwyeqiv5
u+YfjyW6hY0XHgL+XVAEV8/+LbzvXMAaq7afJMbfc2hIkCwU9D9SGuTSyxTDYWnP
4vkYxboznxSjBF25cfe1lNj2M8FawTSLfJvdkzrnE6JwYZ+vj+vYxXX4M2bUdGc6
N3ec592kD3ZDZopD8p/7DEJ4Y9HiD2971KE9dJeFt0g5QdYg/NA6s/rob8SKunE3
vouXsXgxT7PntgMTzlSdriVZzH81Xwj3QEUxeCp6
-----END CERTIFICATE-----`;
const CA_EXTRA = (Deno.env.get("DFE_CA_PEM") || "").trim();
const AUTORIDADES_SEFAZ = [GLOBALSIGN_ROOT_R46, ...(CA_EXTRA.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [])];

type Init = { method: string; headers: Record<string, string>; body?: string };
type Resposta = { status: number; texto: string };

// SEFAZ (NF-e e CT-e): cliente TLS próprio (tls.ts). O TLS do runtime não serve: a NF-e pede o
// certificado por renegociação e a CT-e não aceita as cifras GCM. A conexão é reaproveitada entre os lotes
// da mesma execução (o aperto de mão com renegociação custa CPU, que a Edge Function tem pouca).
const clientesSefaz = new Map<string, ClienteHttps>();

async function requisicaoSefaz(url: string, init: Init, cred: Credencial): Promise<Resposta> {
  const chave = new URL(url).host + "|" + cred.certPem.slice(-120);
  let cliente = clientesSefaz.get(chave);
  if (!cliente) {
    cliente = new ClienteHttps({ certPem: cred.certPem, keyPem: cred.keyPem, autoridades: AUTORIDADES_SEFAZ, tempoMs: 60_000 });
    clientesSefaz.set(chave, cliente);
  }
  try {
    const r = await cliente.requisicao(url, init);
    return { status: r.status, texto: r.texto };
  } catch (e) {
    throw new Error(`Falha na conexão com ${new URL(url).host}: ${(e as Error)?.message ?? e}`);
  }
}

// Execuções em andamento nesta instância (o botão e o agendamento podem rodar juntos): as conexões com a
// SEFAZ só são fechadas quando a última termina.
let execucoes = 0;
export function iniciarExecucao() {
  execucoes++;
}
export function encerrarConexoes() {
  execucoes = Math.max(0, execucoes - 1);
  if (execucoes > 0) return;
  for (const c of clientesSefaz.values()) c.fechar();
  clientesSefaz.clear();
}

// ADN (NFS-e): TLS do runtime (Deno.createHttpClient), só HTTP/1.1.
// deno-lint-ignore no-explicit-any
const D = Deno as any;
// deno-lint-ignore no-explicit-any
const clientes = new WeakMap<Credencial, any>();

function clienteDeno(cred: Credencial) {
  if (clientes.has(cred)) return clientes.get(cred);
  const op = { http1: true, http2: false, ...(CA_EXTRA ? { caCerts: [CA_EXTRA] } : {}) };
  let cliente;
  try {
    cliente = D.createHttpClient({ cert: cred.certPem, key: cred.keyPem, ...op });
  } catch (_e) {
    // versões antigas do Deno usavam outros nomes
    cliente = D.createHttpClient({ certChain: cred.certPem, privateKey: cred.keyPem, ...op });
  }
  clientes.set(cred, cliente);
  return cliente;
}

async function requisicaoAdn(url: string, init: Init, cred: Credencial): Promise<Resposta> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 60_000);
  try {
    const r = await fetch(url, { ...init, client: clienteDeno(cred), signal: ctrl.signal } as RequestInit);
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
  const r = await requisicaoSefaz(URLS[tipo], {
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
  const r = await requisicaoAdn(url, { method: "GET", headers: { Accept: "application/json" } }, cred);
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

// ------------------------------------------------------------------------------------- NFS-e: pular o histórico
// O ADN só entrega por NSU, desde o primeiro documento da empresa (anos de notas). Para começar perto da data de
// início, procura o NSU a partir do qual os documentos são dessa data em diante: avança em saltos que dobram até
// passar da data (ou do fim) e depois faz busca binária. Cada sondagem lê só a data do primeiro documento do lote.
type Sonda = { vazio: boolean; data: string | null };

async function sondarAdn(cred: Credencial, cnpj: string, nsu: number): Promise<Sonda> {
  const r = await requisicaoAdn(`${URLS.nfse}/${nsu}?cnpjConsulta=${cnpj}&lote=true`, { method: "GET", headers: { Accept: "application/json" } }, cred);
  // deno-lint-ignore no-explicit-any
  let corpo: any = null;
  try { corpo = r.texto ? JSON.parse(r.texto) : null; } catch (_e) { corpo = null; }
  const itens = corpo?.LoteDFe ?? [];
  if (r.status === 404 || corpo?.StatusProcessamento === "NENHUM_DOCUMENTO_LOCALIZADO" || (r.status < 400 && corpo && !itens.length)) return { vazio: true, data: null };
  if (r.status >= 400 || !corpo) throw new Error("Falha ao sondar o ADN (HTTP " + r.status + ").");
  const d = itens[0];
  let data = /^\d{4}-\d{2}-\d{2}/.test(String(d.DataHoraGeracao ?? "")) ? String(d.DataHoraGeracao).slice(0, 10) : null;
  if (!data && d.ArquivoXml) {
    const xml = await descompactarBase64(String(d.ArquivoXml));
    data = (xml.match(/<(?:\w+:)?(?:dhProc|dhEvento|dhEmi)>(\d{4}-\d{2}-\d{2})/) ?? [])[1] ?? null;
  }
  return { vazio: false, data };
}

// NSU de onde continuar a leitura (antes da data de início, sem perder nada dela), ou null se não há o que pular.
export async function inicioAdn(cred: Credencial, cnpj: string, ultNsu: number, dataInicio: string): Promise<number | null> {
  const antes = (s: Sonda) => !s.vazio && !!s.data && s.data < dataInicio;
  if (!antes(await sondarAdn(cred, cnpj, ultNsu))) return null;
  let lo = ultNsu;          // documentos de lo: anteriores à data de início
  let hi: number | null = null;  // documentos de hi: da data de início em diante, ou fim
  let passo = 1000;
  let sondas = 1;
  while (hi === null && sondas < 25) {
    const n = lo + passo;
    sondas++;
    if (antes(await sondarAdn(cred, cnpj, n))) { lo = n; passo *= 2; } else hi = n;
  }
  if (hi === null) return lo > ultNsu ? lo : null;
  while (hi - lo > 50 && sondas < 50) {
    const meio = Math.floor((lo + hi) / 2);
    sondas++;
    if (antes(await sondarAdn(cred, cnpj, meio))) lo = meio; else hi = meio;
  }
  return lo > ultNsu ? lo : null;
}
