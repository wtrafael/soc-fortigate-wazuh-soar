#!/bin/bash
# Heartbeat externo do Wazuh Manager.
#
# A cada execução confere serviços, processos do Wazuh e disco, e avisa um
# serviço externo (Healthchecks.io ou compatível): sucesso ou falha com o
# diagnóstico. Se o manager cair, travar ou perder a rede, os avisos param e o
# serviço externo alerta; é o caso que nada rodando no próprio manager cobre.
#
# Instalação: /usr/local/sbin/soc-heartbeat.sh (root, 750), cron a cada 5 min.
# Configuração: /etc/soc-heartbeat.conf (root, 600; a URL de ping é um segredo:
# quem a tiver consegue mandar "está tudo bem" em nome do manager).

set -u
CONF=${SOC_HEARTBEAT_CONF:-/etc/soc-heartbeat.conf}
LOG=${SOC_HEARTBEAT_LOG:-/var/ossec/logs/active-responses.log}

HC_URL=""
SERVICES="wazuh-manager wazuh-indexer wazuh-dashboard filebeat rsyslog"
DAEMONS="wazuh-analysisd wazuh-remoted wazuh-execd wazuh-logcollector wazuh-integratord wazuh-db"
DISK_PATHS="/ /var"
DISK_MAX=85
# shellcheck disable=SC1090
[ -r "$CONF" ] && . "$CONF"

log() { printf '%s soc-heartbeat: %s\n' "$(date '+%Y/%m/%d %H:%M:%S')" "$1" >> "$LOG" 2>/dev/null; }

problems=()

for s in $SERVICES; do
  state=$(systemctl is-active "$s" 2>/dev/null)
  [ "$state" = "active" ] || problems+=("serviço $s: ${state:-desconhecido}")
done

if [ -n "$DAEMONS" ]; then
  status=$(/var/ossec/bin/wazuh-control status 2>/dev/null)
  for d in $DAEMONS; do
    grep -q "^$d is running" <<< "$status" || problems+=("processo $d parado")
  done
fi

for p in $DISK_PATHS; do
  [ -d "$p" ] || continue
  used=$(df --output=pcent "$p" 2>/dev/null | tail -1 | tr -dc '0-9')
  [ -n "$used" ] && [ "$used" -ge "$DISK_MAX" ] && problems+=("disco $p em ${used}% (limite ${DISK_MAX}%)")
done

if [ ${#problems[@]} -eq 0 ]; then
  endpoint="$HC_URL"
  body="ok: serviços e processos ativos, disco abaixo de ${DISK_MAX}%"
else
  endpoint="$HC_URL/fail"
  body=$(printf '%s\n' "${problems[@]}")
  joined=$(printf '%s; ' "${problems[@]}")
  log "erro: heartbeat: ${joined%; }"
fi

if [ -z "$HC_URL" ]; then
  log "erro: heartbeat: HC_URL não configurada em $CONF"
  exit 1
fi

# Poucas tentativas e timeout curto: o cron roda de novo em 5 minutos.
if ! printf '%s\n' "$body" | curl -fsS -m 10 --retry 3 -o /dev/null --data-binary @- "$endpoint" 2>/dev/null; then
  log "erro: heartbeat: não foi possível avisar o serviço externo"
  exit 1
fi
[ ${#problems[@]} -eq 0 ] || exit 1
exit 0
