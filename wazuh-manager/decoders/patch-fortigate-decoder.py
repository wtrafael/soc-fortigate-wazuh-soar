#!/usr/bin/env python3
"""Gera uma cópia endurecida do decoder padrão do FortiGate do Wazuh.

Problema: o decoder padrão (ruleset/decoders/0100-fortigate_decoders.xml)
extrai cada campo com expressões sem âncora, como user=(\\.*)\\s, que acham a
chave em qualquer ponto da linha, inclusive dentro do valor da URL ou do
User-Agent. Com "?user=<caracteres especiais>" na URL, o campo user (dstuser)
fica inválido e o analysisd recusa o active response ("Invalid username ...
Possible logging attack"): o ataque é detectado, mas o IP não vai para a
quarentena.

Correção, sem redistribuir o arquivo do Wazuh (GPL):
  1. o campo user (dstuser, nos decoders v5 e v6) vira o campo dinâmico
     fgt_user, que o analysisd não valida para active response; nenhuma regra
     padrão do FortiGate usa esse campo;
  2. as chaves usadas pelas regras do projeto passam a exigir um espaço antes
     (\\s), como um campo de verdade do log, e não um pedaço de valor.

Uso (no manager, como root):
  python3 patch-fortigate-decoder.py            # gera o arquivo e ajusta o ossec.conf
  python3 patch-fortigate-decoder.py --check    # só confere se o patch está aplicado

Rode de novo depois de atualizar o Wazuh: o arquivo original pode mudar.
"""
import re
import shutil
import sys

SRC = "/var/ossec/ruleset/decoders/0100-fortigate_decoders.xml"
DST = "/var/ossec/etc/decoders/0100-fortigate_decoders-soc.xml"
OSSEC = "/var/ossec/etc/ossec.conf"
EXCLUDE = "<decoder_exclude>ruleset/decoders/0100-fortigate_decoders.xml</decoder_exclude>"
ANCORAR = ("srcip", "dstip", "type", "subtype", "direction", "action")


def patch(texto):
    n_anc = 0
    for chave in ANCORAR:
        velho = f'<regex>{chave}="(\\.*)"|{chave}=(\\.*)\\s|{chave}=(\\.*)$</regex>'
        novo = f'<regex>\\s{chave}="(\\.*)"|\\s{chave}=(\\.*)\\s|\\s{chave}=(\\.*)$</regex>'
        n_anc += texto.count(velho)
        texto = texto.replace(velho, novo)
    texto, n_user = re.subn(r'(<regex>user="\(\\\.\*\)"\|user=\(\\\.\*\)\\s\|user=\(\\\.\*\)\$</regex>\s*)<order>(?:dst)?user</order>',
                            r'\1<order>fgt_user</order>', texto)
    cabecalho = ("<!--\n  Cópia gerada por patch-fortigate-decoder.py (soc-fortigate-wazuh-soar) a partir de\n"
                 f"  {SRC}.\n  Não edite à mão: rode o script de novo depois de atualizar o Wazuh.\n-->\n")
    return cabecalho + texto, n_anc, n_user


def main():
    original = open(SRC, encoding="utf-8").read()
    novo, n_anc, n_user = patch(original)
    if n_user != 2 or n_anc < len(ANCORAR):
        sys.exit(f"padrões não encontrados (user={n_user}, âncoras={n_anc}); o decoder do Wazuh mudou, revise o script")

    if "--check" in sys.argv:
        try:
            ok = open(DST, encoding="utf-8").read() == novo and EXCLUDE in open(OSSEC, encoding="utf-8").read()
        except FileNotFoundError:
            ok = False
        print("patch aplicado" if ok else "patch ausente ou desatualizado")
        sys.exit(0 if ok else 1)

    with open(DST, "w", encoding="utf-8") as f:
        f.write(novo)
    shutil.chown(DST, "wazuh", "wazuh")

    conf = open(OSSEC, encoding="utf-8").read()
    if EXCLUDE not in conf:
        shutil.copy2(OSSEC, OSSEC + ".antes-decoder-soc")
        conf = conf.replace("<ruleset>", "<ruleset>\n    " + EXCLUDE, 1)
        open(OSSEC, "w", encoding="utf-8").write(conf)
    print(f"ok: {DST} ({n_anc} campos ancorados, user -> fgt_user); rode wazuh-analysisd -t e reinicie o manager")


if __name__ == "__main__":
    main()
