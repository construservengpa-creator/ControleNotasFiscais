# Banco do Controle de Notas

O sistema roda no projeto Supabase **Estoque** (`qjmqburjyqlgwjihvlgp`), em área própria:

- tabelas e funções no schema `controle_notas`; arquivos nos buckets `notas-anexos` e `validador-relatorios`;
- sessão do navegador em `sb-notas-auth-token` (a mesma em `index.html` e `validador/index.html`);
- **as migrations desta pasta são de antes da mudança e citam `public.`** Troque por `controle_notas.` antes de rodar
  qualquer uma de novo: no `public` ficam as tabelas do Estoque;
- Edge Functions `receber-nota-estoque` e `importar-ambiente-nacional`, com verify_jwt desligado;
- o certificado A1 fica no Vault e só entra pela tela do sistema.

Detalhes da mudança: `Painel-suprimentos/supabase/MIGRACAO-ESTOQUE.md`.
