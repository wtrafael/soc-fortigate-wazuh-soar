#!/usr/bin/env bash
# Cenários de validação, executados a partir do Kali.
# Cada cenário sai de um IP diferente, para a quarentena de um não afetar o próximo.
#
# Uso:  sudo ./run-scenarios.sh <ip_do_servidor> [interface]
# Ex.:  sudo ./run-scenarios.sh 192.168.20.100 eth0
#
# Pré-requisitos no servidor: página /restrito/ com autenticação básica (para o
# cenário de força bruta) e banner do Apache sem versão (ServerTokens Prod).
# Só use contra ambiente próprio ou com autorização.

set -u
TARGET="${1:?informe o IP do servidor}"
IFACE="${2:-eth0}"
BASE="https://${TARGET}"
UA="Mozilla/5.0"   # o WAF bloqueia o User-Agent padrão do curl como "Bad Robot"

declare -A SRC=(
  [cti]=192.168.10.250
  [sqli]=192.168.10.101
  [rce]=192.168.10.102
  [rajada]=192.168.10.103
  [brute]=192.168.10.104
  [apache]=192.168.10.105
  [robot]=192.168.10.106
)

for ip in "${SRC[@]}"; do
  ip addr show dev "$IFACE" | grep -q "inet ${ip}/" || ip addr add "${ip}/24" dev "$IFACE"
done

req() {  # req <ip_origem> <caminho> [user-agent]
  curl -sk -A "${3:-$UA}" -o /dev/null -w "%{http_code}" --max-time 5 --interface "$1" "${BASE}$2"
}
step() { printf '\n== %s (origem %s)\n' "$1" "$2"; }

echo "=== rodada $(date -u +%FT%TZ)"
step "1. IP da lista CTI -> 100550/100551, quarentena" "${SRC[cti]}"
echo "HTTP $(req "${SRC[cti]}" /)   (esperado 200; o bloqueio vem depois do log)"

step "2. SQLi com senha, token e CPF na URL -> 100515, quarentena, URL mascarada no Slack" "${SRC[sqli]}"
echo "HTTP $(req "${SRC[sqli]}" "/login.php?user=admin&password=Teste123&token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0ZSJ9.x&cpf=123.456.789-09&id=1'%20OR%20'1'='1")"

step "3. Injeção de comando -> 100517, quarentena" "${SRC[rce]}"
echo "HTTP $(req "${SRC[rce]}" "/?cmd=whoami;cat+/etc/passwd")"

step "4. Rajada de XSS -> 100515, quarentena logo no primeiro evento" "${SRC[rajada]}"
for i in 1 2 3 4 5; do printf '%s ' "$(req "${SRC[rajada]}" "/?q=<script>alert($i)</script>")"; sleep 1; done; echo

step "5. Força bruta, 6 senhas erradas -> 100570, quarentena" "${SRC[brute]}"
for i in 1 2 3 4 5 6; do
  printf '%s ' "$(curl -sk -A "$UA" -o /dev/null -w "%{http_code}" --interface "${SRC[brute]}" -u "admin:errada$i" "${BASE}/restrito/")"
done; echo

step "6. Comando que o WAF não reconhece, visto no Apache -> 100561, quarentena" "${SRC[apache]}"
echo "HTTP $(req "${SRC[apache]}" "/?cmd=id")   (esperado 200/404: passou pelo WAF)"

step "7. Scanner (User-Agent do curl), 7 requisições -> 100516 e correlação 100520" "${SRC[robot]}"
for _ in 1 2 3 4 5 6 7; do printf '%s ' "$(req "${SRC[robot]}" / "curl/8.0")"; sleep 1; done; echo

sleep 3
step "8. Quarentena ativa (esperado 000)" "${SRC[rce]}"
echo "HTTP $(req "${SRC[rce]}" /)"

cat <<EOF

Próximos passos:
  - web shell (100560), no servidor: sudo touch /var/www/html/teste_fim.php
  - após 5 min, repita o passo 8: deve voltar 200 (remoção automática)
  - remover os IPs extras:
      for ip in ${SRC[*]}; do sudo ip addr del \$ip/24 dev ${IFACE}; done
EOF
