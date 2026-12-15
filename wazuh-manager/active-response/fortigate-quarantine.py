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
#
# Configuração em /var/ossec/etc/fortigate-quarantine.conf (root:wazuh, 640).
# O wazuh-execd não repassa variáveis de ambiente customizadas para os scripts,
# por isso a configuração fica em arquivo e não em env.

import ipaddress
import json
import re
import ssl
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
        # Igual ao <timeout> do ossec.conf; usado pelo --cleanup
        "TTL": "300",
        # IP para onde o FortiGate deve mandar o syslog; usado pelo --healthcheck
        "SYSLOG_SERVER": "",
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


def add(fgt, group, name, ip, ttl):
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
        log(f"add {ip}: já estava no grupo {urllib.parse.unquote(group)}, validade renovada")
        return
    fgt.call("POST", f"/api/v2/cmdb/firewall/addrgrp/{group}/member", {"name": name})
    log(f"add {ip}: adicionado ao grupo {urllib.parse.unquote(group)}")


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


def healthcheck(fgt, group, expected_syslog):
    """Falha (exceção) se a API não responder ou se o syslog não apontar para o manager."""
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
        add(fgt, group, name, ip, int(conf["TTL"]))
    else:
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
    if "--healthcheck" in args:
        try:
            healthcheck(fgt, group, conf["SYSLOG_SERVER"])
        except Exception as exc:
            log(f"erro: healthcheck: {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # o execd não mostra stderr; tudo vai para o log
        log(f"erro: {type(exc).__name__}: {exc}")
