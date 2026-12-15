"""Valida a sintaxe dos arquivos de regras, decoders e configuração do Wazuh.

Os arquivos do Wazuh têm vários elementos na raiz (ex.: vários <group>), o que
não é XML válido para um parser comum; por isso cada arquivo é envolvido num
elemento artificial antes da leitura.

    python3 tests/check_xml.py
"""
import pathlib
import re
import sys
import xml.dom.minidom

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = [
    "wazuh-manager/rules/local_rules.xml",
    "wazuh-manager/decoders/fortigate_quarantine_decoder.xml",
    "wazuh-manager/ossec.conf",
    "wazuh-agent/ossec.conf",
]

failed = False
for rel in FILES:
    text = (ROOT / rel).read_text(encoding="utf-8")
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    try:
        xml.dom.minidom.parseString(f"<root>{text}</root>")
        print(f"ok    {rel}")
    except Exception as exc:
        failed = True
        print(f"ERRO  {rel}: {exc}")

sys.exit(1 if failed else 0)
