// Certificado A1 (.pfx / .p12) → chave e certificado em PEM para a conexão TLS mútua.
import forge from "npm:node-forge@1.3.1";

export type Credencial = {
  certPem: string;      // certificado do titular seguido da cadeia que veio no .pfx
  keyPem: string;       // chave privada (PKCS#8)
  titular: string;
  cnpj: string | null;  // CNPJ do titular (ICP-Brasil: "RAZÃO SOCIAL:CNPJ" no CN, ou OID 2.16.76.1.3.3)
  validade: Date;
  inicio: Date;
};

export function abrirPfx(pfxBase64: string, senha: string): Credencial {
  let p12: forge.pkcs12.Pkcs12Pfx;
  try {
    const der = forge.util.decode64(pfxBase64.replace(/\s+/g, ""));
    p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(der), false, senha);
  } catch (_e) {
    throw new Error("Não foi possível abrir o certificado: confira o arquivo (.pfx/.p12) e a senha.");
  }
  const chaves = [
    ...(p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] ?? []),
    ...(p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] ?? []),
  ].filter((b) => b.key);
  const certs: forge.pki.Certificate[] = (p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] ?? [])
    .map((b: forge.pkcs12.Bag) => b.cert).filter((c: forge.pki.Certificate | undefined): c is forge.pki.Certificate => !!c);
  if (!chaves.length || !certs.length) throw new Error("O arquivo não tem a chave privada e o certificado (precisa ser um certificado A1).");

  const chave = chaves[0].key as forge.pki.rsa.PrivateKey;
  // certificado do titular: o que tem a mesma chave pública
  const titular = certs.find((c: forge.pki.Certificate) => {
    const pub = c.publicKey as forge.pki.rsa.PublicKey;
    return pub.n && pub.n.equals(chave.n) && pub.e.equals(chave.e);
  }) ?? certs[0];
  const cadeia = certs.filter((c: forge.pki.Certificate) => c !== titular);

  const cn = String(titular.subject.getField("CN")?.value ?? "");
  let cnpj = (cn.match(/:(\d{14})\s*$/) || [])[1] ?? null;
  if (!cnpj) {
    // subjectAltName otherName 2.16.76.1.3.3 = CNPJ
    const der = forge.asn1.toDer(forge.pki.certificateToAsn1(titular)).getBytes();
    const m = der.match(/\x06\x05\x60\x4c\x01\x03\x03[\s\S]{2,8}?(\d{14})/);
    cnpj = m ? m[1] : null;
  }
  const keyPem = forge.pki.privateKeyInfoToPem(forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(chave)));
  const certPem = [titular, ...cadeia].map((c) => forge.pki.certificateToPem(c)).join("");
  return {
    certPem, keyPem, titular: cn.replace(/:\d{14}\s*$/, "") || cn, cnpj,
    validade: titular.validity.notAfter, inicio: titular.validity.notBefore,
  };
}
