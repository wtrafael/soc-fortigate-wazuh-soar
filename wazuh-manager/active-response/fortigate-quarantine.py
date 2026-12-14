#!/var/ossec/framework/python/bin/python3
# Active response: coloca o IP de origem do alerta no grupo de quarentena do
# FortiGate (comando "add") e remove quando o timeout do Wazuh expira ("delete").
#
# Configuração em /var/ossec/etc/fortigate-quarantine.conf (root:wazuh, 640).
# O wazuh-execd não repassa variáveis de ambiente customizadas para os scripts,
# por isso a configuração fica em arquivo e não em env.

import ipaddress
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

CONF_FILE = "/var/ossec/etc/fortigate-quarantine.conf"
LOG_FILE = "/var/ossec/logs/active-responses.log"
AR_NAME = "fortigate-quarantine"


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


class FortiGate:
    def __init__(self, conf):
        self.base = conf["FGT_URL"].rstrip("/")
        self.token = conf["FGT_TOKEN"]
        self.vdom = conf["FGT_VDOM"]
        self.ctx = tls_context(conf)

    def call(self, method, path, payload=None):
        url = f"{self.base}{path}?vdom={urllib.parse.quote(self.vdom)}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        })
        with urllib.request.urlopen(req, context=self.ctx, timeout=10) as resp:
            return resp.status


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


def add(fgt, group, name, ip):
    try:
        fgt.call("POST", "/api/v2/cmdb/firewall/address", {
            "name": name,
            "subnet": f"{ip} 255.255.255.255",
            "comment": "Wazuh active response",
        })
    except urllib.error.HTTPError as e:
        # FortiOS responde 500 (erro -5) quando o objeto já existe
        if e.code != 500:
            raise
    try:
        fgt.call("POST", f"/api/v2/cmdb/firewall/addrgrp/{group}/member", {"name": name})
        log(f"add {ip}: adicionado ao grupo {group}")
    except urllib.error.HTTPError as e:
        if e.code in (424, 500):
            log(f"add {ip}: já estava no grupo {group}")
        else:
            raise


def delete(fgt, group, name, ip):
    quoted = urllib.parse.quote(name, safe="")
    for path in (f"/api/v2/cmdb/firewall/addrgrp/{group}/member/{quoted}",
                 f"/api/v2/cmdb/firewall/address/{quoted}"):
        try:
            fgt.call("DELETE", path)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                log(f"delete {ip}: falha em {path}: HTTP {e.code}")
    log(f"delete {ip}: removido da quarentena (timeout expirado)")


def main():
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

    conf = load_conf()
    if is_protected(ip, conf):
        log(f"regra {rule_id}: {ip} está na allowlist, nenhuma ação")
        return

    if command == "add" and not ask_execd(str(ip)):
        log(f"regra {rule_id}: {ip} já tem bloqueio ativo, execd abortou")
        return

    fgt = FortiGate(conf)
    group = urllib.parse.quote(conf["GROUP_NAME"], safe="")
    name = f"Wazuh-Block-{ip}"
    if command == "add":
        add(fgt, group, name, ip)
    else:
        delete(fgt, group, name, ip)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # o execd não mostra stderr; tudo vai para o log
        log(f"erro: {type(exc).__name__}: {exc}")
