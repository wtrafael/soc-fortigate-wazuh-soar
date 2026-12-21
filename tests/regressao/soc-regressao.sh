#!/bin/bash
# Confere o teste de regressão das detecções (roda no Wazuh Manager).
#
# O Kali roda tests/run-scenarios.sh (timer semanal ou na mão). Este script,
# chamado pelo cron a cada 10 minutos, procura alertas dos IPs de teste. Quando
# acha uma rodada nova e já se passaram ESPERA_MIN minutos desde o primeiro
# alerta, confere uma vez se cada cenário gerou a regra esperada, se a
# quarentena aconteceu e se o bloqueio de 5 minutos foi removido.
#
# Resultado em /var/ossec/logs/active-responses.log, prefixo "soc-regressao:".
# "erro:" vira o alerta 100581 no Slack. Se o relógio saltou durante a janela
# (VM suspensa), uma falta vira "aviso:" (inconclusivo), sem alerta. Sucesso atualiza o arquivo que o
# wazuh-metrics.sh lê, e o Zabbix alarma se passar 8 dias sem sucesso.

set -u
ALERTS=${ALERTS:-/var/ossec/logs/alerts/alerts.json}
AR_LOG=${AR_LOG:-/var/ossec/logs/active-responses.log}
STATE=${STATE:-/var/lib/soc-regressao}
ESPERA_MIN=${ESPERA_MIN:-15}
CONF=${CONF:-/etc/soc-regressao.conf}

mkdir -p "$STATE"

python3 - "$ALERTS" "$AR_LOG" "$STATE" "$ESPERA_MIN" "$CONF" <<'PY'
import json, os, re, subprocess, sys, time
from datetime import datetime, timedelta, timezone

alerts_path, ar_path, state, espera, conf = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]

# Cenário: (IP de origem, regras aceitas, espera quarentena?)
# Iguais aos de tests/run-scenarios.sh. /etc/soc-regressao.conf pode trocar,
# uma linha por cenário: "IP regra[|regra] q|-"
EXPECT = [
    ("192.168.10.250", {"100550", "100551"}, True),
    ("192.168.10.101", {"100515"}, True),
    ("192.168.10.102", {"100517"}, True),
    ("192.168.10.103", {"100515"}, True),
    ("192.168.10.104", {"100570"}, True),
    ("192.168.10.105", {"100561"}, True),
    ("192.168.10.106", {"100516"}, False),
    ("192.168.10.106", {"100520"}, True),
]
if os.path.exists(conf):
    linhas = [l.split() for l in open(conf) if l.strip() and not l.startswith("#")]
    EXPECT = [(l[0], set(l[1].split("|")), l[2] == "q") for l in linhas if len(l) == 3]
IPS = {e[0] for e in EXPECT}

agora = datetime.now(timezone.utc)
janela_busca = agora - timedelta(hours=3)

def ts_alerta(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z")

# Alertas recentes dos IPs de teste (lê só o fim do arquivo)
alertas = []
try:
    with open(alerts_path, "rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - 50 * 1024 * 1024))
        for linha in f:
            try:
                a = json.loads(linha)
            except ValueError:
                continue
            ip = (a.get("data") or {}).get("srcip")
            if ip in IPS:
                t = ts_alerta(a["timestamp"])
                if t >= janela_busca:
                    alertas.append((t, ip, a["rule"]["id"]))
except FileNotFoundError:
    sys.exit(0)

if not alertas:
    sys.exit(0)

alertas.sort()
marcador = os.path.join(state, "ultima-rodada")
ultima = 0.0
if os.path.exists(marcador):
    ultima = float(open(marcador).read().strip() or 0)

novos = [a for a in alertas if a[0].timestamp() > ultima]
if not novos:
    sys.exit(0)
inicio = novos[0][0]
if agora - inicio < timedelta(minutes=espera):
    sys.exit(0)   # rodada ainda em andamento; confere na próxima execução

fim = inicio + timedelta(minutes=espera)
vistos = {(ip, rid) for t, ip, rid in alertas if inicio - timedelta(minutes=2) <= t <= fim}

# Log da automação: horário local do manager, sem fuso
ini_local = (inicio - timedelta(minutes=2)).astimezone().replace(tzinfo=None)
fim_local = (fim + timedelta(minutes=5)).astimezone().replace(tzinfo=None)
adds, remocoes = {}, set()
try:
    for linha in open(ar_path, errors="replace"):
        m = re.match(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) fortigate-quarantine: (.*)$", linha)
        if not m:
            continue
        t = datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")
        if not (ini_local <= t <= fim_local):
            continue
        msg = m.group(2)
        a = re.match(r"add (\S+): .*bloqueio de (\S+)\)", msg)
        if a:
            adds[a.group(1)] = a.group(2)
        r = re.match(r"(?:delete|cleanup:) (\S+?):? .*removido", msg)
        if r:
            remocoes.add(r.group(1))
except FileNotFoundError:
    pass

faltas = []
total_q = ok_q = total_r = ok_r = 0
for ip, regras, quarentena in EXPECT:
    if not any((ip, r) in vistos for r in regras):
        faltas.append(f"{'/'.join(sorted(regras))} de {ip}")
    if quarentena:
        total_q += 1
        if ip in adds:
            ok_q += 1
            if adds[ip] == "5min":      # reincidência (1h/24h) não é removida a tempo
                total_r += 1
                if ip in remocoes:
                    ok_r += 1
                else:
                    faltas.append(f"remoção da quarentena de {ip}")
        else:
            faltas.append(f"quarentena de {ip}")

total_q = len({e[0] for e in EXPECT if e[2]})
ok_det = sum(1 for ip, regras, _ in EXPECT if any((ip, r) in vistos for r in regras))
resumo = f"{ok_det}/{len(EXPECT)} detecções, {len(set(adds) & IPS)}/{total_q} quarentenas, {ok_r}/{total_r} remoções"
quando = inicio.astimezone().strftime("%Y-%m-%d %H:%M")

# VM suspensa (notebook dormindo) congela cron e execd e faz o relógio saltar:
# nesse caso uma falta não prova defeito nas detecções.
salto = ""
if faltas:
    try:
        r = subprocess.run(["journalctl", "--no-pager", "-q",
                            "--since", ini_local.strftime("%Y-%m-%d %H:%M:%S"),
                            "--until", fim_local.strftime("%Y-%m-%d %H:%M:%S"),
                            "-g", "Forward time jump|Clock change detected"],
                           capture_output=True, text=True, timeout=30)
        salto = r.stdout.strip().splitlines()[0][:80] if r.stdout.strip() else ""
    except (OSError, subprocess.SubprocessError):
        pass

stamp = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
with open(ar_path, "a") as log:
    if faltas and salto:
        log.write(f"{stamp} soc-regressao: aviso: regressao de {quando} inconclusiva, o relógio saltou na janela (VM suspensa?): {resumo}; faltou: {'; '.join(sorted(set(faltas)))}\n")
    elif faltas:
        log.write(f"{stamp} soc-regressao: erro: regressao de {quando}: {resumo}; faltou: {'; '.join(sorted(set(faltas)))}\n")
    else:
        log.write(f"{stamp} soc-regressao: ok: regressao de {quando}: {resumo}\n")
        ok_file = os.path.join(state, "ultimo-sucesso")
        open(ok_file, "w").write(str(time.time()))
        os.chmod(ok_file, 0o644)

open(marcador, "w").write(str(fim.timestamp()))
PY
