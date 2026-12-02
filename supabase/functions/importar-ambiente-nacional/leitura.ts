// Leitura dos documentos fiscais recebidos do Ambiente Nacional (NF-e, CT-e, NFS-e).
// Devolve só o que o Controle de Notas usa para criar/vincular cards. Sem acesso a rede.
import { XMLParser } from "npm:fast-xml-parser@4.5.0";

// deno-lint-ignore no-explicit-any
type No = any;

export type Documento = {
  categoria: "resumo" | "documento" | "evento" | "outro";
  chave: string | null;
  numero: string | null;
  serie: string | null;
  emitente: string | null;
  cnpjEmitente: string | null;
  destinatario: string | null;
  cnpjDestinatario: string | null;
  valor: number | null;
  dataEmissao: string | null; // aaaa-mm-dd
  evento: string | null;
  dados: Record<string, unknown>;
};

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: "@_",
  removeNSPrefix: true,
  parseTagValue: false,
  parseAttributeValue: false,
  trimValues: true,
});

export function lerXml(xml: string): No {
  return parser.parse(xml);
}

const digitos = (v: unknown) => String(v ?? "").replace(/\D/g, "");
const texto = (v: unknown): string | null => {
  if (v === undefined || v === null) return null;
  if (typeof v === "object") { const o = v as No; return o["#text"] !== undefined ? texto(o["#text"]) : null; }
  const t = String(v).trim();
  return t === "" ? null : t;
};
const numero = (v: unknown): number | null => {
  const t = texto(v);
  if (t === null || !isFinite(Number(t))) return null;
  return Number(t);
};
const data = (v: unknown): string | null => {
  const t = texto(v);
  return t && /^\d{4}-\d{2}-\d{2}/.test(t) ? t.slice(0, 10) : null;
};
const lista = (v: unknown): No[] => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
const semZeros = (v: string | null) => (v === null ? null : v.replace(/^0+(?=\d)/, ""));

// Primeiro nó com esse nome em qualquer profundidade.
export function achar(no: No, nome: string): No {
  if (no === null || typeof no !== "object") return undefined;
  if (Array.isArray(no)) {
    for (const item of no) {
      const r = achar(item, nome);
      if (r !== undefined) return r;
    }
    return undefined;
  }
  if (nome in no) return no[nome];
  for (const k of Object.keys(no)) {
    if (k.startsWith("@_") || k === "#text") continue;
    const r = achar(no[k], nome);
    if (r !== undefined) return r;
  }
  return undefined;
}
// Todos os nós com esse nome.
function acharTodos(no: No, nome: string, saida: No[] = []): No[] {
  if (no === null || typeof no !== "object") return saida;
  if (Array.isArray(no)) { no.forEach((i) => acharTodos(i, nome, saida)); return saida; }
  for (const k of Object.keys(no)) {
    if (k === nome) saida.push(...lista(no[k]));
    else if (!k.startsWith("@_") && k !== "#text") acharTodos(no[k], nome, saida);
  }
  return saida;
}
const doc = (no: No) => digitos(texto(no?.CNPJ) ?? texto(no?.CPF)) || null;

const vazio = (categoria: Documento["categoria"]): Documento => ({
  categoria, chave: null, numero: null, serie: null, emitente: null, cnpjEmitente: null,
  destinatario: null, cnpjDestinatario: null, valor: null, dataEmissao: null, evento: null, dados: {},
});

// Número e série a partir da chave de 44 dígitos (NF-e / CT-e).
function daChave(chave: string) {
  return { serie: semZeros(chave.slice(22, 25)), numero: semZeros(chave.slice(25, 34)), cnpjEmitente: chave.slice(6, 20) };
}

// ------------------------------------------------------------------------------------- NF-e
export function interpretarNFe(schema: string, xml: string): Documento {
  const raiz = lerXml(xml);
  const s = schema.toLowerCase();
  if (s.startsWith("resnfe")) {
    const r = achar(raiz, "resNFe");
    const chave = digitos(texto(r?.chNFe));
    return {
      ...vazio("resumo"),
      chave: chave || null,
      ...(chave.length === 44 ? daChave(chave) : {}),
      emitente: texto(r?.xNome),
      cnpjEmitente: doc(r) ?? (chave.length === 44 ? chave.slice(6, 20) : null),
      valor: numero(r?.vNF),
      dataEmissao: data(r?.dhEmi),
      dados: { tpNF: texto(r?.tpNF), cSit: texto(r?.cSitNFe), nProt: texto(r?.nProt) },
    };
  }
  if (s.startsWith("procnfe") || s.startsWith("nfeproc")) {
    const inf = achar(raiz, "infNFe");
    const ide = inf?.ide, emit = inf?.emit, dest = inf?.dest;
    const chave = digitos(texto(achar(raiz, "chNFe")) ?? inf?.["@_Id"]);
    const cStat = texto(achar(achar(raiz, "protNFe"), "cStat"));
    return {
      ...vazio("documento"),
      chave: chave || null,
      numero: semZeros(texto(ide?.nNF)),
      serie: texto(ide?.serie),
      emitente: texto(emit?.xNome),
      cnpjEmitente: doc(emit),
      destinatario: texto(dest?.xNome),
      cnpjDestinatario: doc(dest),
      valor: numero(achar(inf?.total, "vNF")),
      dataEmissao: data(ide?.dhEmi) ?? data(ide?.dEmi),
      dados: {
        tpNF: texto(ide?.tpNF), natOp: texto(ide?.natOp), cStat,
        cSit: cStat && !["100", "150"].includes(cStat) ? (cStat === "101" || cStat === "151" ? "3" : null) : "1",
      },
    };
  }
  if (s.startsWith("resevento") || s.startsWith("proceventonfe") || s.startsWith("procevento")) {
    return interpretarEvento(raiz, "chNFe");
  }
  return vazio("outro");
}

// ------------------------------------------------------------------------------------- CT-e
const TOMADOR_GRUPO: Record<string, string> = { "0": "rem", "1": "exped", "2": "receb", "3": "dest" };

export function interpretarCTe(schema: string, xml: string): Documento {
  const raiz = lerXml(xml);
  const s = schema.toLowerCase();
  if (s.startsWith("proceventocte") || s.startsWith("procevento")) return interpretarEvento(raiz, "chCTe");
  const inf = achar(raiz, "infCte");
  if (!inf) return vazio("outro");
  const ide = inf.ide, emit = inf.emit;
  const chave = digitos(texto(achar(raiz, "chCTe")) ?? inf["@_Id"]);
  // Tomador: toma3/toma (0 remetente, 1 expedidor, 2 recebedor, 3 destinatário), toma4 com os dados dele,
  // ou o grupo "toma" do CT-e OS.
  const toma4 = ide?.toma4;
  const codToma = texto((ide?.toma3 ?? ide?.toma03)?.toma) ?? texto(toma4?.toma);
  const grupoToma = toma4 ?? (inf.toma && typeof inf.toma === "object" ? inf.toma : undefined) ??
    inf[TOMADOR_GRUPO[codToma ?? "3"] ?? "dest"];
  const nfeChaves = [...new Set(acharTodos(inf, "infNFe").map((n) => digitos(texto(n?.chave))).filter((k) => k.length === 44))];
  const cStat = texto(achar(achar(raiz, "protCTe"), "cStat"));
  return {
    ...vazio("documento"),
    chave: chave || null,
    numero: semZeros(texto(ide?.nCT)),
    serie: texto(ide?.serie),
    emitente: texto(emit?.xNome),
    cnpjEmitente: doc(emit),
    destinatario: texto(grupoToma?.xNome),
    cnpjDestinatario: doc(grupoToma),
    valor: numero(inf.vPrest?.vTPrest),
    dataEmissao: data(ide?.dhEmi) ?? data(ide?.dEmi),
    dados: {
      tomadorNome: texto(grupoToma?.xNome), tomadorCnpj: doc(grupoToma), codTomador: codToma,
      nfeChaves, cStat, cSit: cStat && !["100", "150"].includes(cStat) ? null : "1",
    },
  };
}

// ------------------------------------------------------------------------------------- NFS-e
export function interpretarNFSe(tipoDocumento: string, xml: string): Documento {
  const raiz = lerXml(xml);
  if (/evento/i.test(tipoDocumento) || achar(raiz, "infEvento") || achar(raiz, "infPedReg")) {
    const inf = achar(raiz, "infPedReg") ?? achar(raiz, "infEvento");
    const chave = digitos(texto(achar(raiz, "chNFSe")));
    // o tipo do evento é o nome do grupo: e101101 (cancelamento), e105102 (cancelamento por substituição)...
    const grupo = inf && typeof inf === "object" ? Object.keys(inf).find((k) => /^e\d{6}$/.test(k)) : undefined;
    const det = grupo ? inf[grupo] : undefined;
    return {
      ...vazio("evento"),
      chave: chave || null,
      evento: texto(det?.xDesc) ?? grupo ?? null,
      dados: {
        tpEvento: grupo ? grupo.slice(1) : null,
        dhEvento: texto(achar(raiz, "dhEvento")) ?? texto(achar(raiz, "dhProc")),
        justificativa: texto(det?.xMotivo) ?? texto(achar(det, "xMotivo")),
      },
    };
  }
  const inf = achar(raiz, "infNFSe");
  if (!inf) return vazio("outro");
  const infDps = achar(inf, "infDPS");
  const toma = infDps?.toma, prest = infDps?.prest, emit = inf.emit;
  const chave = digitos(String(inf["@_Id"] ?? ""));
  return {
    ...vazio("documento"),
    chave: chave || null,
    numero: semZeros(texto(inf.nNFSe)),
    serie: texto(infDps?.serie),
    emitente: texto(emit?.xNome) ?? texto(prest?.xNome),
    cnpjEmitente: doc(emit) ?? doc(prest),
    destinatario: texto(toma?.xNome),
    cnpjDestinatario: doc(toma),
    valor: numero(achar(infDps?.valores, "vServ")) ?? numero(achar(inf.valores, "vLiq")),
    dataEmissao: data(infDps?.dhEmi) ?? data(infDps?.dCompet) ?? data(inf.dhProc),
    dados: {
      valorLiquido: texto(achar(inf.valores, "vLiq")),
      servico: texto(achar(infDps?.serv, "xDescServ")),
      municipio: texto(inf.xLocPrestacao) ?? texto(inf.xLocEmi),
      competencia: data(infDps?.dCompet),
    },
  };
}

// ------------------------------------------------------------------------------------- eventos NF-e / CT-e
function interpretarEvento(raiz: No, campoChave: "chNFe" | "chCTe"): Documento {
  const inf = achar(raiz, "infEvento") ?? achar(raiz, "resEvento");
  const chave = digitos(texto(achar(raiz, campoChave)));
  const tp = texto(achar(inf, "tpEvento"));
  return {
    ...vazio("evento"),
    chave: chave || null,
    ...(chave.length === 44 ? { numero: daChave(chave).numero, serie: daChave(chave).serie } : {}),
    evento: texto(achar(inf, "descEvento")) ?? texto(achar(inf, "xEvento")) ?? tp,
    dados: {
      tpEvento: tp,
      dhEvento: texto(achar(inf, "dhEvento")),
      justificativa: texto(achar(inf, "xJust")),
      correcao: texto(achar(inf, "xCorrecao")),
    },
  };
}

// ------------------------------------------------------------------------------------- utilidades
export async function descompactarBase64(b64: string): Promise<string> {
  const bytes = Uint8Array.from(atob(b64.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  // gzip (1f 8b); se não for, devolve como texto
  if (bytes[0] !== 0x1f || bytes[1] !== 0x8b) return new TextDecoder().decode(bytes);
  const fluxo = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  return await new Response(fluxo).text();
}
