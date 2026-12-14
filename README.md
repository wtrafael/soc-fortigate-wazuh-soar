# FortiGate WAF + Wazuh: detecção e bloqueio automático

Laboratório de defesa para uma aplicação web publicada em DMZ. O FortiGate faz a inspeção SSL e o WAF na entrada, manda os logs para o Wazuh, e o Wazuh correlaciona esses eventos com os logs do Apache e com o FIM do servidor. Quando uma regra de maior severidade dispara, um active response coloca o IP de origem em quarentena no FortiGate pela API REST e tira automaticamente depois de 5 minutos. Os alertas vão para um canal do Slack com dados pessoais e segredos mascarados.

> Ambiente de laboratório. Todos os endereços são de redes privadas ou de documentação (RFC 5737). Os testes ofensivos descritos aqui foram feitos contra máquinas próprias; não reproduza contra sistemas sem autorização.

## Topologia

```mermaid
flowchart LR
    A[Kali<br/>192.168.10.0/24] -->|HTTPS| F[FortiGate<br/>WAF + inspeção SSL]
    F -->|tráfego liberado| W[zhost - Apache<br/>192.168.20.100]
    F -->|syslog UDP 514| M[Wazuh Manager<br/>192.168.20.200]
    W -->|agente: FIM + logs Apache| M
    L[(lista CTI)] -.-> M
    M -->|API REST: add/delete no grupo| F
    M -->|webhook, dados mascarados| S[Slack]
```

| Máquina | Rede | Papel |
|---|---|---|
| Kali | 192.168.10.0/24 (WAN do lab) | origem dos testes |
| FortiGate | WAN 192.168.10.1 / DMZ 192.168.20.1 | inspeção SSL, WAF, política de quarentena |
| zhost (Ubuntu + Apache) | 192.168.20.100, sem saída para a internet | aplicação alvo, agente Wazuh |
| Wazuh Manager | 192.168.20.200 | regras, lista CTI, active response, integração Slack |

## Regras

Todas em [`wazuh-manager/rules/local_rules.xml`](wazuh-manager/rules/local_rules.xml), faixa 100500–100599.

| ID | Nível | Gatilho | MITRE | Resposta |
|---|:-:|---|---|---|
| 100510 | 10 | qualquer bloqueio do WAF | T1190 | Slack |
| 100515 | 12 | assinatura de SQLi ou XSS no WAF | T1190 | Slack + quarentena |
| 100516 | 9 | scanner / Bad Robot | T1595.002 | Slack |
| 100517 | 12 | injeção de comando no WAF | T1190, T1059.004 | Slack + quarentena |
| 100520 | 14 | 4+ bloqueios WAF do mesmo IP em 60s | T1190 | Slack + quarentena |
| 100550 / 100551 | 13 | IP de origem na lista CTI (FortiGate / Apache) | T1595 | Slack + quarentena |
| 100560 | 14 | arquivo executável novo em `/var/www/html` (FIM) | T1505.003 | Slack |
| 100561 | 15 | padrão de RCE na URL do access.log | T1190, T1059.004 | Slack + quarentena |
| 100570 | 13 | 5+ respostas 401/403 do mesmo IP em 30s | T1110 | Slack + quarentena |

A 100560 não bloqueia nada porque o evento de FIM não tem IP de origem; nesse caso a resposta é investigar o host.

## Como funciona a quarentena

[`fortigate-quarantine.py`](wazuh-manager/active-response/fortigate-quarantine.py) recebe o alerta do `wazuh-execd`:

- **add**: valida o `srcip`, confere a allowlist, faz o handshake `check_keys` com o execd (que evita rodar de novo para um IP já bloqueado) e então cria o objeto `Wazuh-Block-<ip>` e o adiciona ao grupo `Wazuh-Quarantine`. Se o objeto ou a associação já existirem, registra no log e segue.
- **delete**: chamado pelo próprio Wazuh quando o `<timeout>` de 300s expira. Remove o membro do grupo e apaga o objeto.

O bloqueio é temporário de propósito. IP de cliente muda, e um falso positivo com bloqueio permanente vira chamado. Se o mesmo IP voltar a atacar, ele volta para a quarentena.

## Alertas no Slack e dados pessoais

O [`custom-slack`](wazuh-manager/integrations/custom-slack) monta a mensagem e passa **todo** texto (inclusive a descrição da regra) por um filtro que mascara:

- parâmetros como `password`, `senha`, `token`, `api_key`, `secret`, `session_id`, `cpf`, em query string e em JSON;
- cabeçalhos `Bearer`/`Basic` e JWTs soltos;
- CPF e CNPJ formatados;
- e-mails (fica só o domínio).

Os campos também são truncados em 300 caracteres. Mais detalhes sobre tratamento de dados em [`docs/LGPD.md`](docs/LGPD.md).

## Instalação

### FortiGate

Os comandos estão em [`fortigate/cli-configuration.txt`](fortigate/cli-configuration.txt). Resumo:

1. Perfil de inspeção SSL de **entrada** com o certificado do servidor (`server-cert-mode replace`). O perfil pronto `deep-inspection` serve para tráfego de saída.
2. Grupo `Wazuh-Quarantine` e política de `deny` com origem nesse grupo, acima da política WAN → DMZ.
3. Usuário de API com perfil restrito a objetos de endereço e `trusthost` apontando só para o Wazuh Manager.
4. Syslog em formato padrão (key=value) para o Wazuh.

### Wazuh Manager

```bash
# regras e lista CTI
sudo cp wazuh-manager/rules/local_rules.xml /var/ossec/etc/rules/
sudo cp wazuh-manager/lists/cti-malicious-ips /var/ossec/etc/lists/

# active response
sudo install -o root -g wazuh -m 750 wazuh-manager/active-response/fortigate-quarantine.py /var/ossec/active-response/bin/
sudo install -o root -g wazuh -m 640 wazuh-manager/active-response/fortigate-quarantine.conf.example /var/ossec/etc/fortigate-quarantine.conf
sudo nano /var/ossec/etc/fortigate-quarantine.conf   # FGT_URL, FGT_TOKEN, CA_FILE, ALLOWLIST

# integração Slack
sudo install -o root -g wazuh -m 750 wazuh-manager/integrations/custom-slack /var/ossec/integrations/
```

Inclua o bloco de [`wazuh-manager/ossec.conf`](wazuh-manager/ossec.conf) no `/var/ossec/etc/ossec.conf` com a URL real do webhook. Depois:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

### Agente (zhost)

Mescle [`wazuh-agent/ossec.conf`](wazuh-agent/ossec.conf) com a configuração do agente e reinicie com `sudo systemctl restart wazuh-agent`.

## Testes

Os scripts têm testes que rodam sem Wazuh nem FortiGate:

```bash
python3 -m unittest discover -s tests -v
```

Para testar as regras, use o `wazuh-logtest` com linhas reais de log. Para o active response isolado:

```bash
cat tests/ar-add.json | sudo /var/ossec/active-response/bin/fortigate-quarantine.py
sudo tail /var/ossec/logs/active-responses.log
```

Os cenários executados no laboratório e os resultados estão em [`docs/ARQUITETURA.md`](docs/ARQUITETURA.md#validação).

## Limitações conhecidas

- O bloqueio é reativo: a primeira requisição do atacante chega ao WAF e gera o log que dispara a regra. A lista CTI só antecipa o bloqueio para IPs já conhecidos.
- O script trata só IPv4. IPv6 exigiria `firewall/address6` e `addrgrp6`.
- O nome do decoder (`fortigate-firewall-v5`) e os campos extraídos dependem da versão do FortiOS e do Wazuh; valide com `wazuh-logtest` antes.
- Syslog em UDP não é cifrado. Em produção, prefira TCP com TLS ou um coletor intermediário.
- A lista CTI é estática. Em produção, alimente a partir de um feed e recompile periodicamente.

## Estrutura

```
fortigate/            comandos CLI do FortiGate
wazuh-manager/
  rules/              regras locais
  lists/              lista CTI (formato CDB)
  active-response/    script de quarentena + config de exemplo
  integrations/       integração Slack
  ossec.conf          trechos para o ossec.conf do manager
wazuh-agent/          configuração do agente no servidor web
docs/                 arquitetura, validação e LGPD
tests/                testes dos scripts
```
