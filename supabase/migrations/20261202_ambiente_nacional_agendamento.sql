-- ⏰ Busca automática no Ambiente Nacional (NF-e, CT-e, NFS-e) — de hora em hora, aos 7 minutos.
-- Depende de 20261202_importar_ambiente_nacional.sql. A chamada só faz algo quando um
-- administrador liga a "busca automática" na aba Importar (dfe_config.busca_automatica).
-- A SEFAZ só aceita nova consulta 1 hora depois de chegar ao fim dos documentos; por isso a hora cheia.
create extension if not exists pg_cron;
create extension if not exists pg_net;

select cron.unschedule(jobid) from cron.job where jobname = 'importar-ambiente-nacional';
select cron.schedule(
  'importar-ambiente-nacional',
  '7 * * * *',
  $cron$
  select net.http_post(
    url := 'https://kygainafarusnsstvvhc.supabase.co/functions/v1/importar-ambiente-nacional',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'x-dfe-agendamento', (select decrypted_secret from vault.decrypted_secrets where name = 'dfe_agendamento_segredo')),
    body := '{"acao":"agendado"}'::jsonb,
    timeout_milliseconds := 150000)
  where exists (select 1 from public.dfe_config where id and busca_automatica);
  $cron$
);
