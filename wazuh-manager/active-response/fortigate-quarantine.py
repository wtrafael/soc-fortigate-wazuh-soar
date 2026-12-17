#!/var/ossec/framework/python/bin/python3
# Active response: coloca o IP de origem do alerta no grupo de quarentena do
# FortiGate (comando "add") e remove quando o timeout do Wazuh expira ("delete").
#
# Também roda pelo cron, fora do fluxo de alertas:
#   --cleanup      remove bloqueios vencidos. Cobre o caso em que o manager
#                  reinicia durante uma quarentena: o wazuh-execd perde a fila
#                  de timeouts e o "delete" nunca é chamado.
#   --healthcheck  confere API, certificado, token e o destino do syslog do
#                  FortiGate. Qualquer falha vira uma linha "erro:" no log, que
#                  o Wazuh transforma em alerta (regra 100581).
#   --update-cti   baixa as listas públicas de IPs maliciosos, gera a lista CDB
#                  usada pelas regras 100550/100551 e reinicia o Wazuh se mudou.
#                  Uma vez por dia (a Spamhaus pede no máximo uma por hora).
#                  Com a fonte "misp" em CTI_FEEDS, também puxa os IPs da
#                  instância MISP configurada.
#
# Com MISP_URL definido, cada quarentena vira um avistamento (sighting) no
# MISP, nos indicadores que já tenham aquele IP. Falha no MISP nunca impede o
# bloqueio no FortiGate.
#
# Configuração em /var/ossec/etc/fortigate-quarantine.conf (root:wazuh, 640).
# O wazuh-execd não repassa variáveis de ambiente customizadas para os scripts,
# por isso a configuração fica em arquivo e não em env.

import fcntl
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

CONF_FILE = "/var/ossec/etc/fortigate-quarantine.conf"
LOG_FILE = "/var/ossec/logs/active-responses.log"
AR_NAME = "fortigate-quarantine"
PREFIX = "Wazuh-Block-"
EXPIRY_RE = re.compile(r"expira=(\d+)")


def log(msg):
    ts = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"{ts} {AR_NAME}: {msg}\n")


def load_conf():
    conf = {
        "FGT_URL": "",
        "FGT_TOKEN": "",
        "FGT_VDOM": "root",
        "GROUP_NAME": "Wazuh-Quarantine",
        "VERIFY_TLS": "true",
        "CA_FILE": "",
        "ALLOWLIST": "",
        # Igual ao <timeout> do ossec.conf; duração do primeiro bloqueio
        "TTL": "300",
        # Bloqueio progressivo: duração por ocorrência dentro da janela
        # (1ª, 2ª, 3ª em diante). Vazio = sempre TTL.
        "TIERS": "",
        "OFFENSE_WINDOW": "86400",
        "STATE_FILE": "/var/ossec/var/fortigate-quarantine/offenses.json",
        # Feed de CTI (--update-cti)
        "CTI_FEEDS": "spamhaus_drop,feodo,et_compromised",
        "CTI_LIST": "/var/ossec/etc/lists/cti-malicious-ips",
        "CTI_LOCAL": "/var/ossec/etc/lists/cti-local",
        "CTI_MAX_ENTRIES": "300000",
        "CTI_RESTART": "true",
        # MISP (opcional). A chave fica em arquivo próprio, fora deste .conf
        "MISP_URL": "",
        "MISP_KEY_FILE": "/var/ossec/etc/misp.key",
        "MISP_CA_FILE": "",
        "MISP_DAYS": "30",
        "MISP_SIGHTINGS": "true",
        "MISP_MAX_PAGES": "50",
        # IP para onde o FortiGate deve mandar o syslog; usado pelo --healthcheck
        "SYSLOG_SERVER": "",
        # true = o --healthcheck exige syslog com TLS (mode reliable + enc-algorithm high)
        "SYSLOG_TLS": "false",
    }
    with open(CONF_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            conf[k.strip()] = v.strip()
    if not conf["FGT_URL"] or not conf["FGT_TOKEN"]:
        raise RuntimeError("FGT_URL e FGT_TOKEN precisam estar definidos em " + CONF_FILE)
    return conf


def tls_context(conf):
    if conf["VERIFY_TLS"].lower() == "false":
        # Só para laboratório com certificado autoassinado. Em produção, use CA_FILE.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=conf["CA_FILE"] or None)


def is_protected(ip, conf):
    """IPs que nunca devem ir para quarentena (gateway, manager, redes de gestão)."""
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return True
    for net in filter(None, (n.strip() for n in conf["ALLOWLIST"].split(","))):
        if ip in ipaddress.ip_network(net, strict=False):
            return True
    return False


def parse_tiers(conf):
    raw = conf.get("TIERS") or conf["TTL"]
    return [int(x) for x in raw.split(",") if x.strip()]


def ttl_for(count, tiers):
    """Duração do bloqueio para a N-ésima ocorrência (a última faixa vale para as seguintes)."""
    return tiers[min(max(count, 1), len(tiers)) - 1]


def fmt_duration(seconds):
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}min"
    return f"{seconds}s"


def record_offense(state_file, ip, window, now=None):
    """Registra uma ocorrência do IP e devolve quantas houve dentro da janela.

    O arquivo guarda só IP e horários das ocorrências recentes; o que sai da
    janela é apagado a cada gravação (minimização de dados pessoais).
    """
    now = int(now if now is not None else time.time())
    os.makedirs(os.path.dirname(state_file), mode=0o750, exist_ok=True)
    with open(state_file, "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)  # dois "add" ao mesmo tempo não se sobrescrevem
        f.seek(0)
        raw = f.read()
        try:
            state = json.loads(raw) if raw.strip() else {}
        except ValueError:
            state = {}
        cutoff = now - window
        state = {k: [t for t in v if t > cutoff] for k, v in state.items()}
        state = {k: v for k, v in state.items() if v}
        state.setdefault(str(ip), []).append(now)
        f.seek(0)
        f.truncate()
        json.dump(state, f)
        return len(state[str(ip)])


def expiry_from_comment(comment):
    m = EXPIRY_RE.search(comment or "")
    return int(m.group(1)) if m else None


class FortiGateError(Exception):
    """Erro da API com o código do FortiOS (ex.: -3 não encontrado, -5 duplicado)."""

    def __init__(self, status, code, detail):
        super().__init__(f"HTTP {status}, erro FortiOS {code}: {detail}")
        self.status = status
        self.code = code


class FortiGate:
    def __init__(self, conf):
        self.base = conf["FGT_URL"].rstrip("/")
        self.token = conf["FGT_TOKEN"]
        self.vdom = conf["FGT_VDOM"]
        self.ctx = tls_context(conf)

    def call(self, method, path, payload=None, query=""):
        url = f"{self.base}{path}?vdom={urllib.parse.quote(self.vdom)}{query}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        })
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=10) as resp:
                body = resp.read().decode() or "{}"
                return json.loads(body)
        except urllib.error.HTTPError as e:
            # O FortiOS devolve o motivo real no corpo (campo "error" e "cli_error")
            try:
                body = json.loads(e.read().decode() or "{}")
            except ValueError:
                body = {}
            detail = "; ".join(body.get("cli_error", [])) or e.reason
            raise FortiGateError(e.code, body.get("error"), detail) from None

    def exists(self, path):
        try:
            self.call("GET", path)
            return True
        except FortiGateError as e:
            if e.status == 404 or e.code == -3:
                return False
            raise


def ask_execd(srcip):
    """Handshake do Wazuh 4.x: evita executar duas vezes o 'add' para a mesma chave
    enquanto o bloqueio anterior ainda está ativo."""
    msg = {
        "version": 1,
        "origin": {"name": AR_NAME, "module": "active-response"},
        "command": "check_keys",
        "parameters": {"keys": [srcip]},
    }
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()
    answer = json.loads(sys.stdin.readline() or "{}")
    return answer.get("command") == "continue"


def add(fgt, group, name, ip, ttl, note=""):
    quoted = urllib.parse.quote(name, safe="")
    comment = f"Wazuh active response expira={int(time.time()) + ttl}"
    if fgt.exists(f"/api/v2/cmdb/firewall/address/{quoted}"):
        fgt.call("PUT", f"/api/v2/cmdb/firewall/address/{quoted}", {"comment": comment})
    else:
        fgt.call("POST", "/api/v2/cmdb/firewall/address", {
            "name": name,
            "subnet": f"{ip} 255.255.255.255",
            "comment": comment,
        })

    if fgt.exists(f"/api/v2/cmdb/firewall/addrgrp/{group}/member/{quoted}"):
        log(f"add {ip}: já estava no grupo {urllib.parse.unquote(group)}, validade renovada{note}")
        return
    fgt.call("POST", f"/api/v2/cmdb/firewall/addrgrp/{group}/member", {"name": name})
    log(f"add {ip}: adicionado ao grupo {urllib.parse.unquote(group)}{note}")


def current_expiry(fgt, name):
    quoted = urllib.parse.quote(name, safe="")
    try:
        data = fgt.call("GET", f"/api/v2/cmdb/firewall/address/{quoted}")
    except FortiGateError as e:
        if e.status == 404 or e.code == -3:
            return None
        raise
    results = data.get("results") or [{}]
    return expiry_from_comment(results[0].get("comment"))


def remove(fgt, group, name):
    quoted = urllib.parse.quote(name, safe="")
    for path in (f"/api/v2/cmdb/firewall/addrgrp/{group}/member/{quoted}",
                 f"/api/v2/cmdb/firewall/address/{quoted}"):
        try:
            fgt.call("DELETE", path)
        except FortiGateError as e:
            if e.status != 404 and e.code != -3:
                raise


def cleanup(fgt, group):
    """Remove objetos Wazuh-Block-* cujo comentário indica validade vencida."""
    data = fgt.call("GET", "/api/v2/cmdb/firewall/address",
                    query="&filter=" + urllib.parse.quote(f"name=@{PREFIX}"))
    now = int(time.time())
    removed = 0
    for obj in data.get("results", []):
        name = obj.get("name", "")
        expiry = expiry_from_comment(obj.get("comment"))
        if not name.startswith(PREFIX) or expiry is None or expiry > now:
            continue
        remove(fgt, group, name)
        removed += 1
        log(f"cleanup: {name[len(PREFIX):]} removido (venceu há {now - expiry}s)")
    return removed


def healthcheck(fgt, group, expected_syslog, require_tls=False):
    """Falha (exceção) se a API não responder, se o syslog não apontar para o
    manager ou, com require_tls, se o syslog estiver sem criptografia."""
    fgt.call("GET", f"/api/v2/cmdb/firewall/addrgrp/{group}")
    if not expected_syslog:
        return
    data = fgt.call("GET", "/api/v2/cmdb/log.syslogd/setting")
    res = data.get("results", {})
    if isinstance(res, list):
        res = res[0] if res else {}
    server, status = res.get("server"), res.get("status")
    if status != "enable" or server != expected_syslog:
        raise RuntimeError(
            f"syslog do FortiGate em {server or '-'} (status {status or '-'}), esperado {expected_syslog}")
    if require_tls:
        mode, enc = res.get("mode"), res.get("enc-algorithm")
        if mode != "reliable" or enc not in ("high", "high-medium"):
            raise RuntimeError(f"syslog do FortiGate sem TLS (mode {mode or '-'}, enc-algorithm {enc or '-'})")


# ---------------------------------------------------------------------------
# Feed de CTI
# ---------------------------------------------------------------------------

CTI_SOURCES = {
    # Redes sequestradas ou operadas por criminosos. JSON, uma rede por linha.
    "spamhaus_drop": ("https://www.spamhaus.org/drop/drop_v4.json", "spamhaus"),
    # C2 de botnets rastreadas pelo abuse.ch. Um IP por linha.
    "feodo": ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "text"),
    # IPs comprometidos reportados pela Emerging Threats. Um IP por linha.
    "et_compromised": ("https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "text"),
}


# O Python embutido do Wazuh não usa o repositório de CAs do sistema; sem
# apontar para ele, nenhum certificado público é reconhecido.
SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"


def download(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "wazuh-cti-update/1.0"})
    cafile = SYSTEM_CA if os.path.exists(SYSTEM_CA) else None
    ctx = ssl.create_default_context(cafile=cafile)
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


def parse_feed(text, fmt):
    """Devolve [(rede, referência)] de um feed. Linhas inválidas são ignoradas."""
    nets = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        ref = ""
        if fmt == "spamhaus":
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            raw, ref = obj.get("cidr"), obj.get("sblid") or ""
            if not raw:
                continue  # linha de metadados
        else:
            raw = line.split()[0].split(";")[0]
        try:
            nets.append((ipaddress.ip_network(raw, strict=False), ref))
        except ValueError:
            continue
    return nets


def cdb_keys(net):
    """Converte uma rede IPv4 em chaves de CDB do Wazuh.

    O address_match_key só entende prefixos em fronteira de octeto
    ("10." = /8, "10.1." = /16, "10.1.2." = /24, "10.1.2.3" = /32). Uma /20
    vira 16 chaves /24; arredondar para /16 bloquearia endereços legítimos.
    Redes maiores que /8 são recusadas por serem amplas demais.
    """
    if net.version != 4 or net.prefixlen < 8:
        return []
    target = 32 if net.prefixlen > 24 else ((net.prefixlen + 7) // 8) * 8
    keys = []
    for sub in net.subnets(new_prefix=target) if target != net.prefixlen else [net]:
        octets = str(sub.network_address).split(".")
        keys.append(".".join(octets) if target == 32 else ".".join(octets[: target // 8]) + ".")
    return keys


def build_cti_entries(feeds, allowlist):
    """feeds: {nome: [(rede, ref)]}. Devolve {chave: valor} filtrado."""
    entries = {}
    for name, nets in feeds.items():
        for net, ref in nets:
            if net.version != 4 or not net.is_global:
                continue  # privadas, reservadas, documentação etc.
            if any(net.overlaps(a) for a in allowlist):
                continue
            value = f"{name}_{ref}" if ref else name
            for key in cdb_keys(net):
                entries.setdefault(key, value)
    return entries


def read_cdb(path):
    entries = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and ":" in line:
                    k, v = line.split(":", 1)
                    entries.setdefault(k, v)
    except FileNotFoundError:
        pass
    return entries


def update_cti(conf):
    allowlist = [ipaddress.ip_network(n.strip(), strict=False)
                 for n in conf["ALLOWLIST"].split(",") if n.strip()]
    wanted = [n.strip() for n in conf["CTI_FEEDS"].split(",") if n.strip()]
    current = read_cdb(conf["CTI_LIST"])

    feeds, failed, counts = {}, [], {}
    for name in wanted:
        try:
            if name == "misp":
                if not misp_enabled(conf):
                    raise RuntimeError("fonte misp em CTI_FEEDS, mas MISP_URL está vazio")
                feeds[name] = fetch_misp(Misp(conf), int(conf["MISP_DAYS"]), int(conf["MISP_MAX_PAGES"]))
            elif name in CTI_SOURCES:
                url, fmt = CTI_SOURCES[name]
                feeds[name] = parse_feed(download(url), fmt)
            else:
                log(f"erro: cti: fonte desconhecida '{name}' em CTI_FEEDS")
                continue
        except Exception as exc:
            failed.append(name)
            log(f"erro: cti: falha ao baixar {name}: {type(exc).__name__}: {exc}")

    if wanted and len(failed) == len(wanted):
        log("erro: cti: nenhuma fonte disponível, lista atual mantida")
        return

    entries = build_cti_entries(feeds, allowlist)
    for name in feeds:
        counts[name] = sum(1 for v in entries.values() if v == name or v.startswith(name + "_"))
    # Fonte que falhou hoje: mantém o que ela tinha na lista anterior
    for k, v in current.items():
        if any(v == f or v.startswith(f + "_") for f in failed):
            entries.setdefault(k, v)
    # Entradas manuais têm prioridade e não passam pelos filtros
    entries.update(read_cdb(conf["CTI_LOCAL"]))

    limit = int(conf["CTI_MAX_ENTRIES"])
    if len(entries) > limit:
        log(f"erro: cti: {len(entries)} entradas passam do limite {limit}, lista atual mantida")
        return
    if entries == current:
        log(f"cti: sem mudanças ({len(entries)} entradas)")
        return

    path = conf["CTI_LIST"]
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("".join(f"{k}:{v}\n" for k, v in sorted(entries.items())))
    if os.path.exists(path):
        os.replace(path, path + ".bak")
    os.replace(tmp, path)
    try:
        import grp
        os.chown(path, 0, grp.getgrnam("wazuh").gr_gid)
        os.chmod(path, 0o660)
    except (KeyError, PermissionError):
        pass

    detail = ", ".join(f"{n} {c}" for n, c in counts.items())
    if conf["CTI_RESTART"].lower() != "true":
        log(f"cti: lista atualizada, {len(entries)} entradas ({detail}); reinicie o Wazuh para aplicar")
        return
    check = subprocess.run(["/var/ossec/bin/wazuh-analysisd", "-t"], capture_output=True, text=True)
    if check.returncode != 0:
        os.replace(path + ".bak", path)
        log("erro: cti: wazuh-analysisd -t recusou a lista nova, versão anterior restaurada")
        return
    subprocess.run(["systemctl", "restart", "wazuh-manager"], check=True)
    log(f"cti: lista atualizada, {len(entries)} entradas ({detail}), Wazuh reiniciado")


# ---------------------------------------------------------------------------
# MISP
# ---------------------------------------------------------------------------

MISP_PAGE_SIZE = 10000


class MispError(Exception):
    def __init__(self, status, detail):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


class Misp:
    def __init__(self, conf):
        self.base = conf["MISP_URL"].rstrip("/")
        with open(conf["MISP_KEY_FILE"], encoding="utf-8") as f:
            self.key = f.read().strip()
        if not self.key:
            raise RuntimeError(f"chave do MISP vazia em {conf['MISP_KEY_FILE']}")
        self.ctx = ssl.create_default_context(cafile=conf["MISP_CA_FILE"] or None)

    def call(self, method, path, payload=None, timeout=60):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": self.key,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "wazuh-misp/1.0",
        })
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=timeout) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read().decode() or "{}")
            except ValueError:
                body = {}
            detail = body.get("message") or body.get("errors") or e.reason
            raise MispError(e.code, str(detail)) from None


def misp_query(days, page):
    # Mesma consulta validada no laboratório. returnFormat "text" voltava vazio
    # no MISP 3.0; JSON paginado funciona e permite validar cada valor.
    query = {
        "returnFormat": "json",
        "type": ["ip-src", "ip-dst"],
        "to_ids": 1,
        "enforceWarninglist": 1,
        "limit": MISP_PAGE_SIZE,
        "page": page,
    }
    if int(days) > 0:  # 0 = sem janela (para feeds espelhados com delta merge)
        query["timestamp"] = f"{int(days)}d"
    return query


def misp_nets(attributes):
    """Converte atributos do MISP em [(rede, '')]. Valores inválidos são ignorados."""
    nets = []
    for attr in attributes:
        try:
            nets.append((ipaddress.ip_network(str(attr.get("value", "")).strip(), strict=False), ""))
        except ValueError:
            continue
    return nets


def fetch_misp(misp, days, max_pages):
    """Lê todas as páginas de IPs do MISP. Falha se passar de max_pages."""
    nets = []
    for page in range(1, max_pages + 1):
        data = misp.call("POST", "/attributes/restSearch", misp_query(days, page))
        attrs = (data.get("response") or {}).get("Attribute") or []
        if not attrs:
            return nets
        nets.extend(misp_nets(attrs))
        if len(attrs) < MISP_PAGE_SIZE:
            return nets
    raise RuntimeError(f"mais de {max_pages} páginas de {MISP_PAGE_SIZE} IPs; aumente MISP_MAX_PAGES ou reduza MISP_DAYS")


def misp_sighting(misp, ip, rule_id):
    """Registra um avistamento do IP. Devolve True se algum indicador do MISP tinha o IP."""
    try:
        resp = misp.call("POST", "/sightings/add", {
            "value": str(ip),
            "type": "0",
            "source": f"wazuh-fortigate regra {rule_id}",
        }, timeout=10)
    except MispError as e:
        # Versões anteriores do MISP respondem com erro HTTP quando o IP não existe
        if _misp_unknown(e.detail):
            return False
        raise
    # O MISP 3.0 responde 200 nos dois casos: com o objeto "Sighting" quando
    # gravou, ou só com "message" quando nenhum indicador tinha o valor.
    if resp.get("Sighting"):
        return True
    message = str(resp.get("message") or resp)
    if _misp_unknown(message):
        return False
    raise RuntimeError(f"resposta inesperada do MISP: {message[:200]}")


def _misp_unknown(text):
    """IP que não existe em nenhum indicador não é erro: é só um atacante novo.
    Decide pela mensagem, não pelo status: chave inválida também volta 403."""
    text = text.lower()
    return "no valid attribute" in text or "could not find" in text


def misp_enabled(conf):
    return bool(conf.get("MISP_URL"))


def handle_alert(conf):
    data = json.loads(sys.stdin.readline())
    command = data.get("command")
    alert = data.get("parameters", {}).get("alert", {})
    raw_ip = alert.get("data", {}).get("srcip")
    rule_id = alert.get("rule", {}).get("id", "?")

    if command not in ("add", "delete"):
        return
    try:
        ip = ipaddress.ip_address(str(raw_ip).strip())
    except ValueError:
        log(f"regra {rule_id}: srcip ausente ou inválido, ignorado")
        return
    if ip.version != 4:
        log(f"regra {rule_id}: {ip} é IPv6, fora do escopo deste script")
        return
    if is_protected(ip, conf):
        log(f"regra {rule_id}: {ip} está na allowlist, nenhuma ação")
        return

    if command == "add" and not ask_execd(str(ip)):
        log(f"regra {rule_id}: {ip} já tem bloqueio ativo, execd abortou")
        return

    fgt = FortiGate(conf)
    group = urllib.parse.quote(conf["GROUP_NAME"], safe="")
    name = f"{PREFIX}{ip}"
    if command == "add":
        window = int(conf["OFFENSE_WINDOW"])
        count = record_offense(conf["STATE_FILE"], ip, window)
        ttl = ttl_for(count, parse_tiers(conf))
        note = f" (ocorrência {count} em {fmt_duration(window)}, bloqueio de {fmt_duration(ttl)})"
        add(fgt, group, name, ip, ttl, note)
        if misp_enabled(conf) and conf["MISP_SIGHTINGS"].lower() == "true":
            try:
                if misp_sighting(Misp(conf), ip, rule_id):
                    log(f"misp: avistamento de {ip} registrado (regra {rule_id})")
                else:
                    log(f"misp: {ip} não consta em nenhum indicador, sem avistamento")
            except Exception as exc:
                log(f"erro: misp: avistamento de {ip} falhou: {type(exc).__name__}: {exc}")
    else:
        # O execd sempre chama o delete após o <timeout>. Para reincidentes o
        # bloqueio vale mais tempo; nesse caso fica para o --cleanup remover.
        expiry = current_expiry(fgt, name)
        if expiry and expiry > time.time() + 30:
            until = datetime.fromtimestamp(expiry).strftime("%d/%m %H:%M")
            log(f"delete {ip}: mantido em quarentena até {until} (reincidente)")
            return
        remove(fgt, group, name)
        log(f"delete {ip}: removido da quarentena (timeout expirado)")


def main():
    conf = load_conf()
    args = sys.argv[1:]
    if not args:
        handle_alert(conf)
        return
    fgt = FortiGate(conf)
    group = urllib.parse.quote(conf["GROUP_NAME"], safe="")
    if "--cleanup" in args:
        cleanup(fgt, group)
    if "--update-cti" in args:
        update_cti(conf)
    if "--healthcheck" in args:
        try:
            healthcheck(fgt, group, conf["SYSLOG_SERVER"], conf["SYSLOG_TLS"].lower() == "true")
        except Exception as exc:
            log(f"erro: healthcheck: {type(exc).__name__}: {exc}")
        if misp_enabled(conf):
            try:
                me = Misp(conf).call("GET", "/users/view/me", timeout=10)
                if not (me.get("User") or {}).get("email"):
                    raise RuntimeError("resposta inesperada de /users/view/me")
            except Exception as exc:
                log(f"erro: healthcheck: misp: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # o execd não mostra stderr; tudo vai para o log
        log(f"erro: {type(exc).__name__}: {exc}")
