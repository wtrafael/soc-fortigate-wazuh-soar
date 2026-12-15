#!/bin/bash
# Apaga arquivos locais do Wazuh mais antigos que o prazo configurado.
# O Wazuh não apaga nada sozinho: sem isto, alertas e logs acumulam para sempre.
#
# Instalação: /usr/local/sbin/soc-retencao.sh (root, 750), cron diário.
# Registra no active-responses.log: "erro:" vira alerta 100581 no Slack.

set -u
CONF=/var/ossec/etc/soc-retencao.conf
LOG=/var/ossec/logs/active-responses.log

log() { printf '%s soc-retencao: %s\n' "$(date '+%Y/%m/%d %H:%M:%S')" "$1" >> "$LOG"; }

ALERTS_DAYS=30
ARCHIVES_DAYS=30
OSSEC_LOG_DAYS=90
# shellcheck disable=SC1090
[ -r "$CONF" ] && . "$CONF"

for v in ALERTS_DAYS ARCHIVES_DAYS OSSEC_LOG_DAYS; do
  case "${!v}" in
    ''|*[!0-9]*) log "erro: $v inválido em $CONF ('${!v}'), nada foi apagado"; exit 1 ;;
  esac
  if [ "${!v}" -lt 7 ]; then
    log "erro: $v=${!v} abaixo do mínimo de 7 dias, nada foi apagado"; exit 1
  fi
done

total=0
purge() {  # purge <diretório> <dias> <rótulo>
  local dir=$1 days=$2 label=$3 n
  [ -d "$dir" ] || return 0
  if ! n=$(find "$dir" -type f -mtime +"$days" -print -delete 2>/dev/null | wc -l); then
    log "erro: falha ao limpar $dir"; return 1
  fi
  find "$dir" -mindepth 1 -type d -empty -delete 2>/dev/null
  [ "$n" -gt 0 ] && log "ok: $label: $n arquivos com mais de $days dias removidos"
  total=$((total + n))
}

purge /var/ossec/logs/alerts   "$ALERTS_DAYS"   alertas
purge /var/ossec/logs/archives "$ARCHIVES_DAYS" archives
purge /var/ossec/logs/ossec    "$OSSEC_LOG_DAYS" ossec.log

[ "$total" -eq 0 ] && log "ok: nada a remover"
exit 0
