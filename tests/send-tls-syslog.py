"""Envia uma linha de log, no formato do FortiGate, pelo syslog com TLS.

Simula o FortiGate para testar o caminho rsyslog -> arquivo -> Wazuh sem
depender do equipamento (útil, por exemplo, em VM com licença de avaliação,
que só permite criptografia fraca).

    python3 tests/send-tls-syslog.py --ca ~/lab-syslog-ca.crt --srcip 192.0.2.50

Rode no próprio manager: o rsyslog só aceita conexões de 127.0.0.1 e do FortiGate.
"""
import argparse
import os
import socket
import ssl
import time

p = argparse.ArgumentParser()
p.add_argument("--host", default="127.0.0.1")
p.add_argument("--port", type=int, default=6514)
p.add_argument("--server-name", default="192.168.20.200", help="nome/IP que o certificado precisa ter")
p.add_argument("--ca", required=True, help="certificado da CA que assinou o do rsyslog")
p.add_argument("--srcip", default="192.0.2.50")
args = p.parse_args()

now = time.localtime()
line = (
    f'date={time.strftime("%Y-%m-%d", now)} time={time.strftime("%H:%M:%S", now)} '
    'devname="fgt-lab" devid="FGVM000000000000" logid="1200030248" type="utm" subtype="waf" '
    'eventtype="waf-signature" level="warning" vd="root" policyid=1 '
    f'srcip={args.srcip} srcport=45000 dstip=192.168.20.100 dstport=443 srcintf="port2" dstintf="port3" '
    'proto=6 httpmethod="GET" service="HTTPS" url="https://192.168.20.100/?id=1" severity="medium" '
    'action="blocked" direction="request" agent="Mozilla/5.0" eventid=40000040 msg="SQL Injection (Extended)"'
)

ctx = ssl.create_default_context(cafile=os.path.expanduser(args.ca))
with socket.create_connection((args.host, args.port), timeout=10) as raw:
    with ctx.wrap_socket(raw, server_hostname=args.server_name) as tls:
        tls.sendall(b"<189>" + line.encode() + b"\n")
        print(f"enviado com {tls.version()}: srcip={args.srcip}")
