// Cliente TLS 1.2 mínimo, com certificado de cliente e renegociação, para os servidores da SEFAZ.
//
// Por que existe: o TLS do runtime do Supabase (rustls) não conversa com a SEFAZ —
//   • NFeDistribuicaoDFe (IIS) só pede o certificado do cliente numa renegociação, depois de receber
//     a requisição; o rustls não suporta renegociação e a SEFAZ derruba a conexão;
//   • CTeDistribuicaoDFe não aceita as cifras GCM, as únicas de TLS 1.2 que o rustls oferece.
// Aqui: TLS 1.2 com ECDHE (P-256) + RSA, AES-CBC com HMAC (TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 e
// TLS_ECDHE_RSA_WITH_AES_128/256_CBC_SHA), renegociação segura (RFC 5746) e certificado do cliente quando
// o servidor pedir (no aperto de mão inicial ou numa renegociação). Criptografia: WebCrypto (AES, HMAC,
// ECDH, SHA) e node-forge (RSA e verificação da cadeia do servidor).
import forge from "npm:node-forge@1.3.1";

type Bytes = Uint8Array;
const te = new TextEncoder();
const td = new TextDecoder();
const sub = crypto.subtle;
// deno-lint-ignore no-explicit-any
const buf = (b: Bytes) => b as any as BufferSource;

function juntar(...partes: Bytes[]): Bytes {
  const out = new Uint8Array(partes.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of partes) { out.set(p, o); o += p.length; }
  return out;
}
const u8 = (n: number) => new Uint8Array([n & 255]);
const u16 = (n: number) => new Uint8Array([(n >> 8) & 255, n & 255]);
const u24 = (n: number) => new Uint8Array([(n >> 16) & 255, (n >> 8) & 255, n & 255]);
const le16 = (b: Bytes, o: number) => (b[o] << 8) | b[o + 1];
const le24 = (b: Bytes, o: number) => (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
const vetor8 = (b: Bytes) => juntar(u8(b.length), b);
const vetor16 = (b: Bytes) => juntar(u16(b.length), b);
const vetor24 = (b: Bytes) => juntar(u24(b.length), b);
const binStr = (b: Bytes) => { let s = ""; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return s; };
const deBin = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const iguais = (a: Bytes, b: Bytes) => a.length === b.length && a.every((v, i) => v === b[i]);

async function hmac(hash: string, chave: Bytes, dados: Bytes): Promise<Bytes> {
  const k = await sub.importKey("raw", buf(chave), { name: "HMAC", hash }, false, ["sign"]);
  return new Uint8Array(await sub.sign("HMAC", k, buf(dados)));
}
async function sha256(dados: Bytes): Promise<Bytes> {
  return new Uint8Array(await sub.digest("SHA-256", buf(dados)));
}
// PRF do TLS 1.2 (P_SHA256)
async function prf(segredo: Bytes, rotulo: string, semente: Bytes, tamanho: number): Promise<Bytes> {
  const s = juntar(te.encode(rotulo), semente);
  let a = s;
  const partes: Bytes[] = [];
  let total = 0;
  while (total < tamanho) {
    a = await hmac("SHA-256", segredo, a);
    const p = await hmac("SHA-256", segredo, juntar(a, s));
    partes.push(p);
    total += p.length;
  }
  return juntar(...partes).slice(0, tamanho);
}

// ------------------------------------------------------------------------------------- cifras
type Suite = { id: number; chave: number; mac: "SHA-256" | "SHA-1"; tamMac: number };
const SUITES: Suite[] = [
  { id: 0xc027, chave: 16, mac: "SHA-256", tamMac: 32 }, // ECDHE_RSA_WITH_AES_128_CBC_SHA256
  { id: 0xc013, chave: 16, mac: "SHA-1", tamMac: 20 },   // ECDHE_RSA_WITH_AES_128_CBC_SHA
  { id: 0xc014, chave: 32, mac: "SHA-1", tamMac: 20 },   // ECDHE_RSA_WITH_AES_256_CBC_SHA
];

type Estado = { aes: CryptoKey; macChave: Bytes; suite: Suite; seq: bigint };

const REC = { ccs: 20, alerta: 21, handshake: 22, dados: 23 } as const;
const HS = { helloRequest: 0, clientHello: 1, serverHello: 2, certificado: 11, serverKeyExchange: 12, certRequest: 13, serverHelloDone: 14, certVerify: 15, clientKeyExchange: 16, finished: 20 } as const;

const ALERTAS: Record<number, string> = {
  0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure", 42: "bad_certificate",
  43: "unsupported_certificate", 44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
  47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error", 51: "decrypt_error",
  70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 100: "no_renegotiation", 112: "unrecognized_name",
};

export class ErroTls extends Error {}

export type OpcoesTls = {
  host: string;
  porta?: number;
  certPem: string;          // certificado do cliente (e cadeia)
  keyPem: string;           // chave privada do cliente (PKCS#8 ou PKCS#1)
  autoridades?: string[];   // certificados raiz aceitos para o servidor (PEM); sem isto, não confere a cadeia
  tempoMs?: number;
};

// ------------------------------------------------------------------------------------- conexão
export class ConexaoTls {
  private conn!: Deno.TcpConn;
  private entrada: Bytes = new Uint8Array(0);
  private fimEntrada = false;
  private leitura: Estado | null = null;
  private escrita: Estado | null = null;
  private leituraPendente: Estado | null = null;
  private hsBuf: Bytes = new Uint8Array(0);
  private verifyCliente: Bytes = new Uint8Array(0);
  private verifyServidor: Bytes = new Uint8Array(0);
  private cadeiaCliente: Bytes[];
  private dadosApp: Bytes[] = [];
  private fechado = false;
  certificadoServidor: forge.pki.Certificate | null = null;
  cadeiaServidor: forge.pki.Certificate[] = [];
  renegociacoes = 0;
  certificadoEnviado = false;

  constructor(private op: OpcoesTls) {
    this.cadeiaCliente = (op.certPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [])
      .map((p) => deBin(forge.pem.decode(p)[0].body));
    if (!this.cadeiaCliente.length) throw new ErroTls("Certificado do cliente vazio.");
  }

  async conectar() {
    this.conn = await Deno.connect({ hostname: this.op.host, port: this.op.porta ?? 443 });
    await this.apertoDeMao(false);
  }

  // ---------------------------------------------------------------- camada de registros
  private async lerBytes(n: number): Promise<Bytes | null> {
    while (this.entrada.length < n) {
      if (this.fimEntrada) return null;
      const b = new Uint8Array(32768);
      let lidos: number | null;
      try { lidos = await this.conn.read(b); } catch (e) {
        throw new ErroTls("Conexão encerrada pelo servidor (" + ((e as Error).message || e) + ").");
      }
      if (lidos === null) { this.fimEntrada = true; continue; }
      this.entrada = juntar(this.entrada, b.subarray(0, lidos));
    }
    const out = this.entrada.slice(0, n);
    this.entrada = this.entrada.slice(n);
    return out;
  }

  private async lerRegistro(): Promise<{ tipo: number; dados: Bytes } | null> {
    const cab = await this.lerBytes(5);
    if (!cab) return null;
    const tipo = cab[0];
    const tam = le16(cab, 3);
    if (tam > 18432) throw new ErroTls("Registro TLS grande demais.");
    const corpo = await this.lerBytes(tam);
    if (!corpo) throw new ErroTls("Conexão encerrada no meio de um registro TLS.");
    const dados = this.leitura ? await this.decifrar(this.leitura, tipo, corpo) : corpo;
    if (tipo === REC.alerta) {
      const nivel = dados[0], desc = dados[1];
      if (desc === 0) { this.fechado = true; return null; }
      if (nivel === 2) throw new ErroTls(`O servidor recusou a conexão (alerta TLS ${ALERTAS[desc] ?? desc}).`);
      return await this.lerRegistro(); // aviso: ignora
    }
    return { tipo, dados };
  }

  private async escreverRegistro(tipo: number, dados: Bytes) {
    for (let o = 0; o < dados.length || o === 0; o += 16384) {
      const parte = dados.subarray(o, Math.min(o + 16384, dados.length));
      const corpo = this.escrita ? await this.cifrar(this.escrita, tipo, parte) : parte;
      await this.escreverTudo(juntar(u8(tipo), u16(0x0303), u16(corpo.length), corpo));
      if (dados.length === 0) break;
    }
  }

  private async escreverTudo(b: Bytes) {
    let o = 0;
    while (o < b.length) o += await this.conn.write(b.subarray(o));
  }

  private async cifrar(e: Estado, tipo: number, dados: Bytes): Promise<Bytes> {
    const mac = await hmac(e.suite.mac, e.macChave, juntar(seqBytes(e.seq), u8(tipo), u16(0x0303), u16(dados.length), dados));
    e.seq++;
    const semPad = juntar(dados, mac);
    const p = 15 - (semPad.length % 16);
    const claro = juntar(semPad, new Uint8Array(p + 1).fill(p));
    const iv = crypto.getRandomValues(new Uint8Array(16));
    // o WebCrypto acrescenta um bloco de preenchimento PKCS#7; como o texto já é múltiplo de 16, ele é o último bloco e sai
    const c = new Uint8Array(await sub.encrypt({ name: "AES-CBC", iv: buf(iv) }, e.aes, buf(claro)));
    return juntar(iv, c.subarray(0, claro.length));
  }

  private async decifrar(e: Estado, tipo: number, corpo: Bytes): Promise<Bytes> {
    if (corpo.length < 32 || corpo.length % 16) throw new ErroTls("Registro TLS cifrado inválido.");
    const iv = corpo.subarray(0, 16);
    const c = corpo.subarray(16);
    // bloco extra que decifra para 16 × 0x10 (preenchimento PKCS#7 válido), para o WebCrypto aceitar o texto do TLS
    const ultimo = c.subarray(c.length - 16);
    const extra = new Uint8Array(await sub.encrypt({ name: "AES-CBC", iv: buf(ultimo) }, e.aes, buf(new Uint8Array(0))));
    const claro = new Uint8Array(await sub.decrypt({ name: "AES-CBC", iv: buf(iv) }, e.aes, buf(juntar(c, extra))));
    const p = claro[claro.length - 1];
    const fimDados = claro.length - p - 1 - e.suite.tamMac;
    if (fimDados < 0) throw new ErroTls("Registro TLS com preenchimento inválido.");
    for (let i = claro.length - p - 1; i < claro.length; i++) if (claro[i] !== p) throw new ErroTls("Registro TLS com preenchimento inválido.");
    const dados = claro.slice(0, fimDados);
    const mac = claro.subarray(fimDados, fimDados + e.suite.tamMac);
    const esperado = await hmac(e.suite.mac, e.macChave, juntar(seqBytes(e.seq), u8(tipo), u16(0x0303), u16(dados.length), dados));
    e.seq++;
    if (!iguais(mac, esperado)) throw new ErroTls("Registro TLS com MAC inválido.");
    return dados;
  }

  // ---------------------------------------------------------------- mensagens de handshake
  private async lerMensagem(transcricao: Bytes[] | null): Promise<{ tipo: number; corpo: Bytes; bruto: Bytes }> {
    while (true) {
      if (this.hsBuf.length >= 4) {
        const tam = le24(this.hsBuf, 1);
        if (this.hsBuf.length >= 4 + tam) {
          const bruto = this.hsBuf.slice(0, 4 + tam);
          this.hsBuf = this.hsBuf.slice(4 + tam);
          if (transcricao && bruto[0] !== HS.helloRequest) transcricao.push(bruto);
          return { tipo: bruto[0], corpo: bruto.subarray(4), bruto };
        }
      }
      const r = await this.lerRegistro();
      if (!r) throw new ErroTls("Conexão encerrada durante o aperto de mão TLS.");
      if (r.tipo === REC.handshake) this.hsBuf = juntar(this.hsBuf, r.dados);
      else if (r.tipo === REC.ccs) {
        if (!this.leituraPendente) throw new ErroTls("ChangeCipherSpec inesperado.");
        this.leitura = this.leituraPendente;
        this.leituraPendente = null;
      } else if (r.tipo === REC.dados) this.dadosApp.push(r.dados);
      else throw new ErroTls("Registro TLS inesperado (" + r.tipo + ").");
    }
  }

  private async enviarMensagem(tipo: number, corpo: Bytes, transcricao: Bytes[]) {
    const m = juntar(u8(tipo), u24(corpo.length), corpo);
    transcricao.push(m);
    await this.escreverRegistro(REC.handshake, m);
  }

  // ---------------------------------------------------------------- aperto de mão (inicial ou renegociação)
  private async apertoDeMao(renegociacao: boolean) {
    const transcricao: Bytes[] = [];
    const rCliente = crypto.getRandomValues(new Uint8Array(32));
    const sni = te.encode(this.op.host);
    const exts = juntar(
      ext(0x0000, vetor16(juntar(u8(0), vetor16(sni)))),
      ext(0xff01, vetor8(renegociacao ? this.verifyCliente : new Uint8Array(0))),
      ext(0x000a, vetor16(u16(23))),                 // secp256r1
      ext(0x000b, vetor8(u8(0))),                    // pontos não comprimidos
      ext(0x000d, vetor16(new Uint8Array([4, 1, 5, 1, 6, 1, 2, 1]))), // RSA PKCS#1 com SHA-256/384/512/1
    );
    const hello = juntar(u16(0x0303), rCliente, vetor8(new Uint8Array(0)), vetor16(juntar(...SUITES.map((s) => u16(s.id)))), vetor8(u8(0)), vetor16(exts));
    await this.enviarMensagem(HS.clientHello, hello, transcricao);

    // ServerHello
    let m = await this.lerMensagem(transcricao);
    if (m.tipo !== HS.serverHello) throw new ErroTls("Resposta TLS inesperada do servidor (" + m.tipo + ").");
    const sh = m.corpo;
    if (le16(sh, 0) !== 0x0303) throw new ErroTls("O servidor não aceitou TLS 1.2.");
    const rServidor = sh.slice(2, 34);
    let o = 34;
    o += 1 + sh[o];
    const suiteId = le16(sh, o); o += 2;
    o += 1; // compressão
    const suite = SUITES.find((s) => s.id === suiteId);
    if (!suite) throw new ErroTls("Cifra TLS não suportada escolhida pelo servidor: 0x" + suiteId.toString(16));
    let renegInfo: Bytes | null = null;
    if (o + 2 <= sh.length) {
      const fim = o + 2 + le16(sh, o);
      o += 2;
      while (o + 4 <= fim) {
        const t = le16(sh, o), tam = le16(sh, o + 2);
        if (t === 0xff01) renegInfo = sh.slice(o + 4, o + 4 + tam);
        o += 4 + tam;
      }
    }
    if (renegociacao) {
      if (!renegInfo || !iguais(renegInfo, vetor8(juntar(this.verifyCliente, this.verifyServidor)))) {
        throw new ErroTls("O servidor não confirmou a renegociação segura.");
      }
    } else if (renegInfo && !(renegInfo.length === 1 && renegInfo[0] === 0)) {
      throw new ErroTls("Extensão de renegociação inválida no aperto de mão inicial.");
    }

    // Certificate, ServerKeyExchange, CertificateRequest?, ServerHelloDone
    let pontoServidor: Bytes | null = null;
    let pedeCertificado = false;
    while (true) {
      m = await this.lerMensagem(transcricao);
      if (m.tipo === HS.certificado) this.lerCertificados(m.corpo);
      else if (m.tipo === HS.serverKeyExchange) pontoServidor = await this.conferirServerKeyExchange(m.corpo, rCliente, rServidor);
      else if (m.tipo === HS.certRequest) pedeCertificado = true;
      else if (m.tipo === HS.serverHelloDone) break;
      else throw new ErroTls("Mensagem TLS inesperada (" + m.tipo + ").");
    }
    if (!this.certificadoServidor || !pontoServidor) throw new ErroTls("O servidor não enviou certificado ou chave ECDHE.");

    // Certificate do cliente, ClientKeyExchange, CertificateVerify
    if (pedeCertificado) {
      await this.enviarMensagem(HS.certificado, vetor24(juntar(...this.cadeiaCliente.map(vetor24))), transcricao);
      this.certificadoEnviado = true;
    }
    const par = await sub.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]) as CryptoKeyPair;
    const meuPonto = new Uint8Array(await sub.exportKey("raw", par.publicKey));
    await this.enviarMensagem(HS.clientKeyExchange, vetor8(meuPonto), transcricao);
    const chaveServidor = await sub.importKey("raw", buf(pontoServidor), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const preMestre = new Uint8Array(await sub.deriveBits({ name: "ECDH", public: chaveServidor } as EcdhKeyDeriveParams, par.privateKey, 256));
    const mestre = await prf(preMestre, "master secret", juntar(rCliente, rServidor), 48);
    if (pedeCertificado) {
      const assinatura = new Uint8Array(await sub.sign("RSASSA-PKCS1-v1_5", await chaveAssinatura(this.op.keyPem), buf(juntar(...transcricao))));
      await this.enviarMensagem(HS.certVerify, juntar(new Uint8Array([4, 1]), vetor16(assinatura)), transcricao);
    }

    // chaves
    const bloco = await prf(mestre, "key expansion", juntar(rServidor, rCliente), 2 * suite.tamMac + 2 * suite.chave);
    let p = 0;
    const macC = bloco.slice(p, p += suite.tamMac), macS = bloco.slice(p, p += suite.tamMac);
    const kC = bloco.slice(p, p += suite.chave), kS = bloco.slice(p, p += suite.chave);
    const aes = (k: Bytes) => sub.importKey("raw", buf(k), "AES-CBC", false, ["encrypt", "decrypt"]);
    const novaEscrita: Estado = { aes: await aes(kC), macChave: macC, suite, seq: 0n };
    this.leituraPendente = { aes: await aes(kS), macChave: macS, suite, seq: 0n };

    // ChangeCipherSpec + Finished
    await this.escreverRegistro(REC.ccs, u8(1));
    this.escrita = novaEscrita;
    const verifyC = await prf(mestre, "client finished", await sha256(juntar(...transcricao)), 12);
    await this.enviarMensagem(HS.finished, verifyC, transcricao);
    const esperado = await prf(mestre, "server finished", await sha256(juntar(...transcricao)), 12);
    m = await this.lerMensagem(null);
    if (m.tipo !== HS.finished) throw new ErroTls("O servidor não concluiu o aperto de mão TLS.");
    if (this.leituraPendente) throw new ErroTls("Finished do servidor antes do ChangeCipherSpec.");
    if (!iguais(m.corpo, esperado)) throw new ErroTls("Finished do servidor inválido.");
    this.verifyCliente = verifyC;
    this.verifyServidor = m.corpo.slice();
    if (renegociacao) this.renegociacoes++;
  }

  private lerCertificados(corpo: Bytes) {
    const certs: forge.pki.Certificate[] = [];
    let o = 3;
    const fim = 3 + le24(corpo, 0);
    while (o < fim) {
      const tam = le24(corpo, o);
      certs.push(forge.pki.certificateFromAsn1(forge.asn1.fromDer(binStr(corpo.subarray(o + 3, o + 3 + tam)))));
      o += 3 + tam;
    }
    if (!certs.length) throw new ErroTls("O servidor não enviou certificado.");
    this.cadeiaServidor = certs;
    this.certificadoServidor = certs[0];
    this.conferirServidor(certs);
  }

  private conferirServidor(certs: forge.pki.Certificate[]) {
    const folha = certs[0];
    const agora = new Date();
    if (folha.validity.notAfter < agora || folha.validity.notBefore > agora) throw new ErroTls("Certificado do servidor fora da validade.");
    // nome do servidor
    const san = folha.getExtension("subjectAltName") as { altNames?: { type: number; value: string }[] } | null;
    const nomes = (san?.altNames ?? []).filter((n) => n.type === 2).map((n) => n.value.toLowerCase());
    if (!nomes.length) nomes.push(String(folha.subject.getField("CN")?.value ?? "").toLowerCase());
    const host = this.op.host.toLowerCase();
    const confere = nomes.some((n) => n === host || (n.startsWith("*.") && host.endsWith(n.slice(1)) && host.split(".").length === n.split(".").length));
    if (!confere) throw new ErroTls(`Certificado do servidor não é de ${host} (${nomes.join(", ")}).`);
    if (!this.op.autoridades?.length) return;
    const raizes = this.op.autoridades.map((p) => forge.pki.certificateFromPem(p));
    // cadeia enviada pelo servidor até uma raiz conhecida
    const cadeia = [...certs];
    const ultimo = cadeia[cadeia.length - 1];
    const raiz = raizes.find((r) => r.subject.hash === ultimo.issuer.hash);
    const ehRaiz = raizes.some((r) => r.subject.hash === ultimo.subject.hash && r.publicKey && forge.pki.certificateToPem(r) === forge.pki.certificateToPem(ultimo));
    if (!ehRaiz) {
      if (!raiz) throw new ErroTls("Certificado do servidor emitido por autoridade desconhecida: " + ultimo.issuer.attributes.map((a: { shortName?: string; value?: unknown }) => a.shortName + "=" + a.value).join(", "));
      cadeia.push(raiz);
    }
    for (let i = 0; i < cadeia.length - 1; i++) {
      const c = cadeia[i], emissor = cadeia[i + 1];
      if (c.issuer.hash !== emissor.subject.hash) throw new ErroTls("Cadeia de certificados do servidor fora de ordem.");
      let ok = false;
      try { ok = emissor.verify(c); } catch (_e) { ok = false; }
      if (!ok) throw new ErroTls("Assinatura inválida na cadeia de certificados do servidor.");
      if (i > 0 && (c.validity.notAfter < agora || c.validity.notBefore > agora)) throw new ErroTls("Certificado intermediário do servidor fora da validade.");
    }
  }

  private async conferirServerKeyExchange(corpo: Bytes, rCliente: Bytes, rServidor: Bytes): Promise<Bytes> {
    if (corpo[0] !== 3 || le16(corpo, 1) !== 23) throw new ErroTls("Curva ECDHE não suportada pelo cliente.");
    const tamPonto = corpo[3];
    const params = corpo.subarray(0, 4 + tamPonto);
    const ponto = corpo.slice(4, 4 + tamPonto);
    let o = 4 + tamPonto;
    const hashAlg = corpo[o], sigAlg = corpo[o + 1];
    o += 2;
    const assinatura = corpo.subarray(o + 2, o + 2 + le16(corpo, o));
    if (sigAlg !== 1) throw new ErroTls("Assinatura do servidor não é RSA.");
    const hash = ({ 2: "SHA-1", 4: "SHA-256", 5: "SHA-384", 6: "SHA-512" } as Record<number, string>)[hashAlg];
    if (!hash) throw new ErroTls("Hash de assinatura do servidor não suportado.");
    // RSA pela WebCrypto (nativa): o node-forge, em JavaScript puro, gasta CPU demais no limite da Edge Function
    const spki = deBin(forge.asn1.toDer(forge.pki.publicKeyToAsn1(this.certificadoServidor!.publicKey)).getBytes());
    let ok = false;
    try {
      const pub = await sub.importKey("spki", buf(spki), { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
      ok = await sub.verify("RSASSA-PKCS1-v1_5", pub, buf(assinatura), buf(juntar(rCliente, rServidor, params)));
    } catch (_e) { ok = false; }
    if (!ok) throw new ErroTls("Assinatura ECDHE do servidor inválida.");
    return ponto;
  }

  // ---------------------------------------------------------------- dados da aplicação
  async enviar(dados: Bytes) {
    await this.escreverRegistro(REC.dados, dados);
  }

  // Próximo pedaço de dados da aplicação (null no fim), atendendo renegociações no meio do caminho.
  async receber(): Promise<Bytes | null> {
    while (true) {
      if (this.dadosApp.length) return this.dadosApp.shift()!;
      if (this.fechado) return null;
      if (this.hsBuf.length) {
        const m = await this.lerMensagem(null);
        if (m.tipo !== HS.helloRequest) throw new ErroTls("Mensagem TLS inesperada (" + m.tipo + ").");
        if (this.renegociacoes >= 3) throw new ErroTls("Renegociações TLS demais.");
        await this.apertoDeMao(true);
        continue;
      }
      const r = await this.lerRegistro();
      if (!r) return null;
      if (r.tipo === REC.dados) return r.dados;
      if (r.tipo === REC.handshake) { this.hsBuf = juntar(this.hsBuf, r.dados); continue; }
      throw new ErroTls("Registro TLS inesperado (" + r.tipo + ").");
    }
  }

  // a conexão continua utilizável para outra requisição (keep-alive)?
  get aberta() { return !this.fechado && !this.fimEntrada && !this.encerrada; }
  private encerrada = false;

  fechar() {
    this.encerrada = true;
    try { this.conn?.close(); } catch (_e) { /* já fechada */ }
  }
}

// Chave privada do cliente na WebCrypto (PKCS#8; PKCS#1 é convertido), guardada para as próximas conexões.
const chavesAssinatura = new Map<string, Promise<CryptoKey>>();
function chaveAssinatura(keyPem: string): Promise<CryptoKey> {
  let k = chavesAssinatura.get(keyPem);
  if (!k) {
    const pem = /BEGIN RSA PRIVATE KEY/.test(keyPem)
      ? forge.pki.privateKeyInfoToPem(forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(forge.pki.privateKeyFromPem(keyPem))))
      : keyPem;
    const der = deBin(forge.pem.decode(pem)[0].body);
    k = sub.importKey("pkcs8", buf(der), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    chavesAssinatura.set(keyPem, k);
  }
  return k;
}

function ext(tipo: number, dados: Bytes) { return juntar(u16(tipo), vetor16(dados)); }
function seqBytes(n: bigint): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n);
  return b;
}

// ------------------------------------------------------------------------------------- HTTP/1.1 por cima
export type RespostaHttp = { status: number; cabecalhos: Record<string, string>; texto: string };

type InitHttp = { method: string; headers: Record<string, string>; body?: string };

// Cliente HTTPS para um servidor, reaproveitando a conexão TLS entre requisições (keep-alive): o aperto de
// mão com renegociação e certificado do cliente acontece uma vez só, e não a cada lote.
export class ClienteHttps {
  private con: ConexaoTls | null = null;
  private chave = "";
  constructor(private op: Omit<OpcoesTls, "host" | "porta">) {}

  async requisicao(url: string, init: InitHttp, manter = true): Promise<RespostaHttp> {
    const u = new URL(url);
    const chave = u.host;
    if (this.con && (this.chave !== chave || !this.con.aberta)) this.fechar();
    // numa conexão reaproveitada, o servidor pode tê-la fechado por inatividade: tenta de novo numa nova
    const reaproveitada = !!this.con;
    try {
      return await this.umaVez(u, init, manter);
    } catch (e) {
      this.fechar();
      if (!reaproveitada || !(e instanceof ErroConexaoReaproveitada)) throw e instanceof ErroConexaoReaproveitada ? e.causa : e;
      return await this.umaVez(u, init, manter);
    }
  }

  private async umaVez(u: URL, init: InitHttp, manter: boolean): Promise<RespostaHttp> {
    const nova = !this.con;
    if (nova) {
      this.con = new ConexaoTls({ ...this.op, host: u.hostname, porta: u.port ? Number(u.port) : 443 });
      this.chave = u.host;
    }
    const con = this.con!;
    con.renegociacoes = 0; // o limite de renegociações vale por requisição
    let estourou = false;
    const t = setTimeout(() => { estourou = true; con.fechar(); }, this.op.tempoMs ?? 60_000);
    let recebeuAlgo = false;
    try {
      if (nova) await con.conectar();
      const corpo = init.body ? te.encode(init.body) : new Uint8Array(0);
      const cabReq = {
        Host: u.host, Connection: manter ? "keep-alive" : "close", "User-Agent": "ControleNotasFiscais", ...init.headers,
        ...(init.body !== undefined ? { "Content-Length": String(corpo.length) } : {}),
      };
      const linhas = `${init.method} ${u.pathname}${u.search} HTTP/1.1\r\n` + Object.entries(cabReq).map(([k, v]) => `${k}: ${v}`).join("\r\n") + "\r\n\r\n";
      await con.enviar(juntar(te.encode(linhas), corpo));
      // lê até a resposta terminar: Content-Length, fim dos blocos (chunked) ou fechamento da conexão
      const partes: Bytes[] = [];
      let total = 0;
      let cab: { tamCab: number; tamCorpo: number | null; chunked: boolean } | null = null;
      let completa = false;
      while (true) {
        const parte = await con.receber();
        if (!parte) break;
        recebeuAlgo = true;
        partes.push(parte);
        total += parte.length;
        if (!cab) {
          const s = separarCabecalho(juntar(...partes));
          if (s) {
            const h = cabecalhos(s.cab);
            cab = {
              tamCab: total - s.corpo.length,
              tamCorpo: h["content-length"] !== undefined ? Number(h["content-length"]) : null,
              chunked: (h["transfer-encoding"] ?? "").toLowerCase().includes("chunked"),
            };
          }
        }
        if (cab) {
          if (cab.tamCorpo !== null) { if (total - cab.tamCab >= cab.tamCorpo) { completa = true; break; } }
          else if (cab.chunked && terminaEmBlocoFinal(partes) && respostaCompleta(juntar(...partes))) { completa = true; break; }
        }
      }
      const bruto = juntar(...partes);
      if (!separarCabecalho(bruto)) throw new ErroTls(bruto.length ? "Resposta HTTP incompleta." : "O servidor fechou a conexão sem responder.");
      const r = interpretarHttp(bruto);
      if (!manter || !completa || (r.cabecalhos["connection"] ?? "").toLowerCase() === "close") this.fechar();
      return r;
    } catch (e) {
      if (estourou) throw new ErroTls("Tempo esgotado na conexão com " + u.hostname);
      if (!nova && !recebeuAlgo) throw new ErroConexaoReaproveitada(e);
      throw e;
    } finally {
      clearTimeout(t);
    }
  }

  fechar() {
    this.con?.fechar();
    this.con = null;
  }
}

// os últimos bytes recebidos são "0\r\n\r\n" (último bloco de uma resposta chunked)?
function terminaEmBlocoFinal(partes: Bytes[]): boolean {
  const fim = [48, 13, 10, 13, 10];
  let i = fim.length - 1;
  for (let p = partes.length - 1; p >= 0 && i >= 0; p--) {
    const b = partes[p];
    for (let j = b.length - 1; j >= 0 && i >= 0; j--, i--) if (b[j] !== fim[i]) return false;
  }
  return i < 0;
}

class ErroConexaoReaproveitada extends Error {
  constructor(public causa: unknown) { super(String((causa as Error)?.message ?? causa)); }
}

// Uma requisição avulsa (conexão nova, fechada no fim).
export async function requisicaoHttps(url: string, init: InitHttp, op: Omit<OpcoesTls, "host" | "porta">): Promise<RespostaHttp> {
  const c = new ClienteHttps(op);
  try {
    return await c.requisicao(url, init, false);
  } finally {
    c.fechar();
  }
}

function separarCabecalho(b: Bytes): { cab: string; corpo: Bytes } | null {
  for (let i = 0; i + 3 < b.length; i++) {
    if (b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10) return { cab: td.decode(b.subarray(0, i)), corpo: b.subarray(i + 4) };
  }
  return null;
}
function cabecalhos(cab: string) {
  const h: Record<string, string> = {};
  for (const l of cab.split("\r\n").slice(1)) {
    const i = l.indexOf(":");
    if (i > 0) h[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
  }
  return h;
}
function respostaCompleta(b: Bytes): boolean {
  const s = separarCabecalho(b);
  if (!s) return false;
  const h = cabecalhos(s.cab);
  if (h["content-length"] !== undefined) return s.corpo.length >= Number(h["content-length"]);
  if ((h["transfer-encoding"] ?? "").toLowerCase().includes("chunked")) return desfazerChunked(s.corpo) !== null;
  return false;
}
function desfazerChunked(b: Bytes): Bytes | null {
  const partes: Bytes[] = [];
  let o = 0;
  while (true) {
    let fimLinha = -1;
    for (let i = o; i + 1 < b.length; i++) if (b[i] === 13 && b[i + 1] === 10) { fimLinha = i; break; }
    if (fimLinha < 0) return null;
    const tam = parseInt(td.decode(b.subarray(o, fimLinha)).split(";")[0].trim(), 16);
    if (isNaN(tam)) throw new ErroTls("Resposta HTTP com blocos inválidos.");
    o = fimLinha + 2;
    if (tam === 0) return juntar(...partes);
    if (o + tam + 2 > b.length) return null;
    partes.push(b.subarray(o, o + tam));
    o += tam + 2;
  }
}
function interpretarHttp(b: Bytes): RespostaHttp {
  const s = separarCabecalho(b);
  if (!s) throw new ErroTls(b.length ? "Resposta HTTP incompleta." : "O servidor fechou a conexão sem responder.");
  const status = Number(s.cab.split(" ")[1]);
  const h = cabecalhos(s.cab);
  let corpo = s.corpo;
  if ((h["transfer-encoding"] ?? "").toLowerCase().includes("chunked")) corpo = desfazerChunked(corpo) ?? corpo;
  else if (h["content-length"] !== undefined) corpo = corpo.subarray(0, Number(h["content-length"]));
  return { status, cabecalhos: h, texto: td.decode(corpo) };
}
