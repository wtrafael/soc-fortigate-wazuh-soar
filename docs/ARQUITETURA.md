# Arquitetura e decisões de projeto

Este documento explica por que o laboratório foi montado desse jeito e como validar cada parte. Para instalação, veja o [README](../README.md).

## Objetivo

Proteger uma aplicação web na DMZ em camadas que se complementam:

1. **Borda (FortiGate)**: decifra o HTTPS de entrada e passa o conteúdo pelo WAF. Sem inspeção SSL, o WAF só veria cabeçalhos TLS e SNI.
2. **Correlação (Wazuh Manager)**: junta logs do WAF, do Apache e do FIM, aplica as regras locais e decide quando responder.
3. **Host (agente no zhost)**: detecta o que passou pela borda, como um arquivo novo no docroot.
4. **Resposta (active response + Slack)**: bloqueio temporário na borda e notificação para quem vai investigar.

A ideia é que uma camada cubra o ponto cego da outra. Se uma requisição maliciosa não casar com nenhuma assinatura do WAF, ainda pode aparecer no access.log (regra 100561) ou resultar em um arquivo novo no servidor (regra 100560).

## Fluxo de um ataque

```mermaid
sequenceDiagram
    participant K as Kali
    participant F as FortiGate
    participant W as zhost
    participant M as Wazuh Manager
    participant S as Slack

    K->>F: GET /?cmd=whoami (HTTPS)
    F->>F: decifra, WAF bloqueia
    F->>M: syslog (subtype=waf)
    M->>M: regra 100517 (nível 12)
    M->>S: alerta mascarado
    M->>F: POST address + addrgrp member
    K->>F: nova requisição
    F-->>K: descartada pela política de quarentena
    Note over M,F: 300s depois
    M->>F: DELETE member + address
```

## Decisões

### Inspeção SSL de entrada com o certificado do servidor

O perfil `deep-inspection` que vem pronto no FortiGate re-assina o tráfego com a CA da Fortinet, o que faz sentido para tráfego de saída dos usuários. Para um servidor publicado, o cliente espera o certificado do próprio site, então o perfil usa `server-cert-mode replace` com o certificado do zhost importado no FortiGate.

### Quarentena por grupo de endereços

Em vez de criar uma política por IP, existe uma única política de `deny` com origem no grupo `Wazuh-Quarantine`, acima da política WAN → DMZ. O script só mexe em objetos de endereço e na lista de membros do grupo. Isso permite que o usuário de API tenha permissão apenas em `address`, sem acesso a políticas.

### Bloqueio temporário (TTL de 300s)

Bloqueio permanente automático gera mais problema do que resolve: IPs dinâmicos, NAT de operadora e falsos positivos acabam bloqueando gente legítima. Com timeout, o Wazuh chama o mesmo script com `delete` e o IP sai sozinho. Reincidência coloca de volta.

### Allowlist e validação do IP

Antes de chamar a API, o script:

- valida que `srcip` é um IPv4 de verdade (o valor vem de log, então não pode ir direto para a URL da API);
- ignora loopback, link-local, multicast e `0.0.0.0`;
- ignora qualquer rede da `ALLOWLIST` (gateway, manager, gestão).

Sem isso, um log forjado ou uma regra mal ajustada poderia colocar o próprio Wazuh Manager em quarentena.

### Configuração em arquivo, não em variável de ambiente

O `wazuh-execd` não repassa variáveis de ambiente customizadas para os scripts de active response. O token e a URL ficam em `/var/ossec/etc/fortigate-quarantine.conf`, com dono `root:wazuh` e permissão `640`.

### Verificação TLS ligada por padrão

A chamada à API do FortiGate valida o certificado (`VERIFY_TLS=true`, com `CA_FILE`). Desligar só faz sentido em laboratório com certificado autoassinado, e o script deixa isso explícito no arquivo de configuração.

### Lista CTI em CDB

A lista em `etc/lists/cti-malicious-ips` é compilada pelo Wazuh e consultada com `address_match_key`, que aceita IP e CIDR. No repositório ela tem um IP do próprio laboratório e endereços de documentação (RFC 5737), para não publicar IPs reais de terceiros como maliciosos.

## Validação

Cenários executados a partir do Kali (192.168.10.100 e 192.168.10.250) contra o zhost.

| Cenário | Como reproduzir | Regra esperada | Resultado esperado |
|---|---|---|---|
| IP listado na CTI | `curl -k https://<vip>/` a partir de 192.168.10.250 | 100550 | IP vai para a quarentena após o primeiro evento |
| Injeção de comando | `curl -k "https://<vip>/?cmd=whoami;cat+/etc/passwd"` | 100517 | WAF bloqueia, IP em quarentena |
| SQLi | `curl -k "https://<vip>/?id=1'+OR+'1'='1"` | 100515 | WAF bloqueia, IP em quarentena |
| Rajada de ataques | 4+ requisições bloqueadas em menos de 60s | 100520 | alerta nível 14 |
| Web shell | `sudo touch /var/www/html/teste_fim.php` no zhost | 100560 | alerta no Slack em poucos segundos |
| Força bruta | 5+ requisições com 401 em 30s | 100570 | IP em quarentena |
| Mascaramento | `curl -k "https://<vip>/login.php?user=admin&password=Teste123&token=eyJ...&cmd=whoami"` | 100517 | Slack mostra `password=[REDACTED]` e `token=[REDACTED]` |
| Desbloqueio | aguardar 300s após qualquer quarentena | - | `delete` no active-responses.log e objeto removido no FortiGate |

Para conferir o lado do FortiGate durante o teste:

```
show firewall addrgrp Wazuh-Quarantine
```

E no manager:

```bash
sudo tail -f /var/ossec/logs/active-responses.log
sudo tail -f /var/ossec/logs/alerts/alerts.json | jq 'select(.rule.id|startswith("1005"))'
```

## O que mudaria em produção

- Syslog por TCP/TLS em vez de UDP.
- Lista CTI alimentada por feed (MISP, AbuseIPDB, etc.) com recompilação agendada.
- Suporte a IPv6 no script.
- Escalonamento de TTL para reincidentes (5 min, depois 1 h, depois 24 h).
- Alertas de nível 14+ abrindo chamado automaticamente, além do Slack.
