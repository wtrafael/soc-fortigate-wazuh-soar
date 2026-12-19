#!/bin/bash
# Backup diário do que não se recria sozinho, cifrado para uma chave pública.
#
# Detecta o papel da máquina:
#   - Wazuh Manager (/var/ossec): configuração, regras, decoders, listas,
#     scripts, estado da quarentena, certificados e configs do rsyslog,
#     indexer, filebeat, dashboard e agente do Zabbix.
#   - FortiGate, a partir do manager (com /etc/soc-backup/fgt-backup.token):
#     configuração completa pela API, já cifrada pelo próprio FortiGate.
#   - VM do MISP/Zabbix (/opt/misp-docker, /opt/zabbix): dump do banco do
#     MISP e do Zabbix, .env, compose e certificados.
#
# O arquivo é cifrado com o certificado em /etc/soc-backup/backup-cert.pem
# (openssl cms). A chave privada NÃO fica em nenhum servidor: só no cofre e
# na máquina que guarda os backups. Um backup roubado da VM não pode ser lido.
#
# Saída: /var/backups/soc/<host>-AAAAMMDD-HHMM.tar.gz.p7m (root:adm 640),
# mais o link <host>-latest.tar.gz.p7m, e retenção de KEEP_DAYS dias.
#
# Fora do escopo: os alertas indexados (wazuh-indexer). Eles têm retenção
# própria (ISM) e se perdem numa reconstrução; ver backup/README.md.

set -euo pipefail
umask 077

CERT=${SOC_BACKUP_CERT:-/etc/soc-backup/backup-cert.pem}
DEST=${SOC_BACKUP_DIR:-/var/backups/soc}
KEEP_DAYS=${SOC_BACKUP_KEEP_DAYS:-7}
AR_LOG=/var/ossec/logs/active-responses.log
HOST=$(hostname -s)
STAMP=$(date +%Y%m%d-%H%M)
WORK=""

log() {
  # No manager, a linha entra no Wazuh (decoder fortigate-quarantine) e um
  # "erro:" vira o alerta 100581. Em qualquer máquina, vai também ao syslog.
  if [ -w "$AR_LOG" ]; then
    echo "$(date '+%Y/%m/%d %H:%M:%S') soc-backup: $*" >> "$AR_LOG"
  fi
  logger -t soc-backup -- "$*" 2>/dev/null || true
}

cleanup() { [ -n "$WORK" ] && rm -rf "$WORK"; }
fail() { log "erro: backup: $1"; cleanup; exit 1; }
trap 'fail "falhou na linha $LINENO"' ERR
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || fail "precisa rodar como root"
[ -r "$CERT" ] || fail "certificado $CERT não encontrado"
command -v openssl >/dev/null || fail "openssl não instalado"

WORK=$(mktemp -d /var/tmp/soc-backup.XXXXXX)
mkdir -p "$WORK/dados"
LIST="$WORK/lista"
: > "$LIST"

# Acrescenta à lista só o que existe (cada máquina tem um subconjunto)
add() { for p in "$@"; do [ -e "$p" ] && echo "$p" >> "$LIST"; done; return 0; }

papel=""

if [ -d /var/ossec/etc ]; then
  papel="${papel}manager "
  add /var/ossec/etc \
      /var/ossec/active-response/bin/fortigate-quarantine.py \
      /var/ossec/integrations/custom-slack \
      /var/ossec/var/fortigate-quarantine \
      /etc/rsyslog.d /etc/rsyslog-tls \
      /etc/apparmor.d/local/usr.sbin.rsyslogd \
      /etc/logrotate.d \
      /etc/soc-heartbeat.conf \
      /etc/wazuh-indexer/opensearch.yml /etc/wazuh-indexer/certs \
      /etc/filebeat/filebeat.yml /etc/filebeat/certs \
      /etc/wazuh-dashboard/opensearch_dashboards.yml /etc/wazuh-dashboard/certs
fi

# Configuração do FortiGate, se houver token de backup. O FortiOS 8.0 só
# exporta com senha (config_backup_protection_required): o arquivo já vem
# cifrado pelo FortiGate, e a senha entra no backup para a restauração.
FGT_TOKEN_FILE=/etc/soc-backup/fgt-backup.token
FGT_PASS_FILE=/etc/soc-backup/fgt-backup.pass
FGT_CONF=/var/ossec/etc/fortigate-quarantine.conf
if [ -r "$FGT_TOKEN_FILE" ] && [ -r "$FGT_PASS_FILE" ] && [ -r "$FGT_CONF" ]; then
  papel="${papel}fortigate "
  fgt_url=$(sed -n 's/^FGT_URL=//p' "$FGT_CONF" | head -1)
  fgt_ca=$(sed -n 's/^CA_FILE=//p' "$FGT_CONF" | head -1)
  python3 -c 'import json,sys; print(json.dumps({"password": open(sys.argv[1]).read().strip()}))' \
    "$FGT_PASS_FILE" > "$WORK/fgt-body.json"
  # Token por arquivo de cabeçalho: não aparece na lista de processos
  printf 'Authorization: Bearer %s\n' "$(cat "$FGT_TOKEN_FILE")" > "$WORK/fgt-header"
  code=$(curl -sS -X POST --max-time 60 ${fgt_ca:+--cacert "$fgt_ca"} \
    -H @"$WORK/fgt-header" -H 'Content-Type: application/json' --data @"$WORK/fgt-body.json" \
    -o "$WORK/dados/fortigate.conf" -w '%{http_code}' \
    "$fgt_url/api/v2/monitor/system/config/backup?scope=global") || fail "FortiGate inacessível"
  rm -f "$WORK/fgt-body.json" "$WORK/fgt-header"
  [ "$code" = 200 ] || fail "FortiGate respondeu HTTP $code ao backup"
  # Uma resposta de erro vem em JSON e pequena; o backup cifrado, não
  if [ "$(head -c 1 "$WORK/dados/fortigate.conf")" = "{" ] || [ "$(wc -c < "$WORK/dados/fortigate.conf")" -lt 1024 ]; then
    fail "FortiGate devolveu erro em vez da configuração: $(head -c 120 "$WORK/dados/fortigate.conf" | tr -cd '[:print:]')"
  fi
  add "$FGT_PASS_FILE"
fi

if [ -d /opt/misp-docker ]; then
  papel="${papel}misp "
  add /opt/misp-docker/.env /opt/misp-docker/ssl \
      /opt/misp-docker/docker-compose.yml /opt/misp-docker/docker-compose.override.yml
  # Dump consistente sem parar o MISP. A senha é lida dentro do container.
  ( cd /opt/misp-docker && docker compose exec -T db sh -c \
      'exec mysqldump --single-transaction --routines --no-tablespaces -uroot -p"$MYSQL_ROOT_PASSWORD" "${MYSQL_DATABASE:-misp}"' \
      2>/dev/null ) | gzip > "$WORK/dados/misp.sql.gz"
  [ "$(gzip -dc "$WORK/dados/misp.sql.gz" | head -c 4096 | grep -c 'MySQL dump\|MariaDB dump')" -ge 1 ] \
    || fail "dump do MISP vazio ou inválido"
fi

if [ -d /opt/zabbix ]; then
  papel="${papel}zabbix "
  add /opt/zabbix/.env /opt/zabbix/compose.yaml /opt/zabbix/ssl
  ( cd /opt/zabbix && docker compose exec -T postgres pg_dump -U zabbix zabbix 2>/dev/null ) \
    | gzip > "$WORK/dados/zabbix.sql.gz"
  [ "$(gzip -dc "$WORK/dados/zabbix.sql.gz" | head -c 4096 | grep -c 'PostgreSQL database dump')" -ge 1 ] \
    || fail "dump do Zabbix vazio ou inválido"
fi

# Comum a todas as máquinas
add /etc/cron.d /usr/local/sbin /etc/zabbix /etc/needrestart/conf.d /etc/netplan /etc/soc-backup/backup-cert.pem

[ -n "$papel" ] || fail "nenhum componente do SOC encontrado nesta máquina"

# Manifesto: o que foi incluído e com que versão, para a restauração
{
  echo "host: $HOST"
  echo "data: $(date -Is)"
  echo "papel: $papel"
  if [ -x /var/ossec/bin/wazuh-control ]; then
    /var/ossec/bin/wazuh-control info 2>/dev/null | sed 's/^/wazuh: /' || true
  fi
  if command -v docker >/dev/null; then
    docker ps --format 'imagem: {{.Image}}' 2>/dev/null | sort -u || true
  fi
  echo "caminhos:"; sed 's/^/  /' "$LIST"
} > "$WORK/dados/MANIFESTO.txt"

TAR="$WORK/backup.tar.gz"
tar -czf "$TAR" --warning=no-file-changed -T "$LIST" -C "$WORK/dados" . 2>/dev/null || {
  rc=$?; [ "$rc" -eq 1 ] || fail "tar terminou com código $rc"; }

mkdir -p "$DEST" && chmod 755 "$DEST"   # nomes visíveis (o Zabbix mede a idade); conteúdo cifrado e 640
OUT="$DEST/$HOST-$STAMP.tar.gz.p7m"
openssl cms -encrypt -binary -stream -aes-256-cbc -outform DER \
  -in "$TAR" -out "$OUT.tmp" "$CERT" || fail "falha ao cifrar"
mv -f "$OUT.tmp" "$OUT"
chgrp adm "$OUT" 2>/dev/null || true
chmod 640 "$OUT"
ln -sfn "$(basename "$OUT")" "$DEST/$HOST-latest.tar.gz.p7m"

# Retenção local: o histórico longo fica na máquina que puxa os backups
find "$DEST" -maxdepth 1 -name "$HOST-2*.tar.gz.p7m" -mtime +"$KEEP_DAYS" -delete

size=$(du -h "$OUT" | cut -f1)
log "ok: backup: $(basename "$OUT") ($size; ${papel% })"
