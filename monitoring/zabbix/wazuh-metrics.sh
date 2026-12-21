#!/bin/bash
# Exporta métricas do Wazuh Manager para o agente do Zabbix.
#
# Roda como root pelo cron, a cada minuto, e grava só números num arquivo
# público (/var/lib/wazuh-metrics/metrics.json). O agente do Zabbix lê esse
# arquivo. Assim o usuário zabbix não precisa entrar no grupo wazuh, que
# daria leitura ao token do FortiGate e às chaves do MISP e do AbuseIPDB.
#
# Instalação: /usr/local/sbin/wazuh-metrics.sh (root, 755) e
# /etc/cron.d/wazuh-metrics (ver monitoring/zabbix/README.md).

set -u
RUN=/var/ossec/var/run
OUT_DIR=${WAZUH_METRICS_DIR:-/var/lib/wazuh-metrics}
AR_LOG=/var/ossec/logs/active-responses.log
CTI=/var/ossec/etc/lists/cti-malicious-ips

# Lê chave='valor' de um arquivo .state e devolve só números
st() {
  local v
  v=$(sed -n "s/^$2='\([0-9.]*\)'\$/\1/p" "$RUN/$1" 2>/dev/null | head -1)
  echo "${v:-0}"
}

age() {
  local m
  m=$(stat -c %Y "$RUN/$1" 2>/dev/null) || { echo 999999; return; }
  echo $(( $(date +%s) - m ))
}

# Linhas do log da automação na última hora (o horário do log ordena como texto)
since=$(date -d '1 hour ago' '+%Y/%m/%d %H:%M:%S')
recent() { awk -v s="$since" '($1" "$2) >= s' "$AR_LOG" 2>/dev/null | grep -c -- "$1"; }

cti=$(grep -c ':' "$CTI" 2>/dev/null); cti=${cti:-0}

# Último sucesso do teste de regressão (tests/regressao/soc-regressao.sh)
REG_OK=/var/lib/soc-regressao/ultimo-sucesso
if [ -r "$REG_OK" ]; then
  reg_age=$(( $(date +%s) - $(cut -d. -f1 "$REG_OK") ))
else
  reg_age=999999999
fi

mkdir -p "$OUT_DIR" && chmod 755 "$OUT_DIR"
tmp=$(mktemp "$OUT_DIR/.metrics.XXXXXX")
cat > "$tmp" <<JSON
{
  "analysisd": {
    "state_age": $(age wazuh-analysisd.state),
    "events_received": $(st wazuh-analysisd.state events_received),
    "events_processed": $(st wazuh-analysisd.state events_processed),
    "events_dropped": $(st wazuh-analysisd.state events_dropped),
    "alerts_written": $(st wazuh-analysisd.state alerts_written),
    "event_queue_usage": $(st wazuh-analysisd.state event_queue_usage),
    "rule_matching_queue_usage": $(st wazuh-analysisd.state rule_matching_queue_usage),
    "alerts_queue_usage": $(st wazuh-analysisd.state alerts_queue_usage)
  },
  "remoted": {
    "state_age": $(age wazuh-remoted.state),
    "queue_size": $(st wazuh-remoted.state queue_size),
    "total_queue_size": $(st wazuh-remoted.state total_queue_size),
    "discarded_count": $(st wazuh-remoted.state discarded_count),
    "tcp_sessions": $(st wazuh-remoted.state tcp_sessions)
  },
  "automation": {
    "errors_1h": $(recent ' erro:'),
    "quarantines_1h": $(recent ': add '),
    "cti_entries": $cti,
    "regression_age": $reg_age
  }
}
JSON
chmod 644 "$tmp" && mv -f "$tmp" "$OUT_DIR/metrics.json"
