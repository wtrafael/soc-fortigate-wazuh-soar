# FortiGate WAF + Wazuh: detecção e bloqueio automático

[![CI](https://github.com/wtrafael/soc-fortigate-wazuh-soar/actions/workflows/ci.yml/badge.svg)](https://github.com/wtrafael/soc-fortigate-wazuh-soar/actions/workflows/ci.yml)
[![Licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/wtrafael/soc-fortigate-wazuh-soar)](https://github.com/wtrafael/soc-fortigate-wazuh-soar/releases)
![FortiOS 8.0](https://img.shields.io/badge/FortiOS-8.0-informational)
![Wazuh 4.11](https://img.shields.io/badge/Wazuh-4.11-informational)
![Zabbix 8.0 LTS](https://img.shields.io/badge/Zabbix-8.0%20LTS-informational)

Laboratório de defesa para uma aplicação web publicada em DMZ. O FortiGate faz a inspeção SSL e o WAF na entrada, manda os logs para o Wazuh, e o Wazuh correlaciona esses eventos com os logs do Apache e com o FIM do servidor. Quando uma regra de maior severidade dispara, um active response coloca o IP de origem em quarentena no FortiGate pela API REST e tira automaticamente depois de um tempo que cresce com a reincidência: 5 minutos, 1 hora, 24 horas. Os alertas vão para um canal do Slack com dados pessoais e segredos mascarados.

Testado com **FortiOS 8.0.2** (VM) e **Wazuh 4.11.2**. Do primeiro bloqueio no WAF até o IP entrar em quarentena, o tempo medido foi de 1 a 2 segundos.

> Ambiente de laboratório. Os endereços são de redes privadas ou de documentação (RFC 5737). Os testes ofensivos descritos aqui foram feitos contra máquinas próprias; não reproduza contra sistemas sem autorização.

## Topologia

```mermaid
flowchart LR
    A[Kali<br/>192.168.10.0/24] -->|HTTPS| F[FortiGate<br/>WAF + inspeção SSL]
    F -->|tráfego liberado| W[zhost - Apache<br/>192.168.20.100]
    F -->|syslog TLS 6514, via rsyslog| M[Wazuh Manager<br/>192.168.20.200]
    W -->|agente: FIM + logs Apache| M
    L[(lista CTI)] -.-> M
    P[MISP<br/>rede de gestão] -.->|IPs para a lista CTI| M
    M -.->|avistamentos| P
    M -.->|métricas| Z[Zabbix<br/>rede de gestão]
    Z -->|alarmes| S
    M -->|API REST pela rede de gestão| F
    M -->|webhook, dados mascarados| S[Slack]
```

| Máquina | Interface / rede | Papel |
|---|---|---|
| FortiGate | port2 192.168.10.1 (testes), port3 192.168.20.1 (DMZ), port1 rede de gestão | inspeção SSL, WAF, política de quarentena |
| Kali | 192.168.10.0/24 | origem dos testes |
| zhost (Ubuntu + Apache) | 192.168.20.100, sem saída para a internet | aplicação alvo, agente Wazuh |
| Wazuh Manager | 192.168.20.200 (DMZ) + uma interface na rede de gestão | regras, lista CTI, active response, integração Slack |
| MISP (Docker) | rede de gestão | indicadores de ameaça: alimenta a lista CTI e recebe os avistamentos |
| Zabbix (Docker, na VM do MISP) | rede de gestão | métricas e tendência do manager e da VM do MISP, alarmes no Slack |

A API do FortiGate é acessada pela rede de gestão, não pela DMZ. Assim a interface da DMZ não precisa aceitar HTTPS administrativo. Na rede de gestão, FortiGate e manager usam **IP fixo**: com DHCP, uma troca de endereço derruba a quarentena sem gerar alerta.

## Regras

Todas em [`wazuh-manager/rules/local_rules.xml`](wazuh-manager/rules/local_rules.xml), faixa 100500–100599.

| ID | Nível | Gatilho | MITRE | Resposta |
|---|:-:|---|---|---|
| 100510 | 10 | bloqueio do WAF na requisição | T1190 | Slack |
| 100512 | 5 | bloqueio do WAF na **resposta** do servidor | - | só registro |
| 100515 | 12 | SQLi ou XSS | T1190 | Slack + quarentena |
| 100516 | 9 | scanner / Bad Robot | T1595.002 | Slack |
| 100517 | 12 | injeção de comando | T1190, T1059.004 | Slack + quarentena |
| 100520 | 14 | 5+ bloqueios WAF do mesmo IP em 60s | T1190 | Slack + quarentena |
| 100550 / 100551 | 13 | IP de origem na lista CTI (FortiGate / Apache) | T1595 | Slack + quarentena |
| 100560 | 14 | arquivo executável novo em `/var/www/html` (FIM) | T1505.003 | Slack |
| 100561 | 15 | padrão de RCE na URL do access.log | T1190, T1059.004 | Slack + quarentena |
| 100570 | 13 | 6+ respostas 401/403 do mesmo IP em 30s | T1110 | Slack + quarentena |
| 100580 | 3 | qualquer linha do script de quarentena | - | só registro |
| 100582 | 10 | IP reincidente (3ª ocorrência em 24h, bloqueio de 24h) | - | Slack |
| 100583 | 7 | IP bloqueado que já era indicador no MISP (avistamento registrado) | - | só registro |
| 100581 | 12 | erro do script, do `--healthcheck` ou do MISP (no máximo 1 alerta a cada 30 min) | - | Slack |

Alguns pontos sobre o desenho:

- As regras de FortiGate ficam **abaixo** das regras padrão do Wazuh (`if_group fortigate`). Uma regra raiz com `decoded_as` nunca é avaliada, porque a regra padrão 81620 casa antes.
- A 100512 existe porque o WAF também bloqueia respostas que expõem versão do servidor. Isso é problema de configuração do servidor, não ataque do cliente, e não pode colocar o visitante em quarentena.
- A 100520 é útil sobretudo para eventos que não bloqueiam sozinhos, como scanner. Em SQLi e injeção de comando o IP já cai na quarentena no primeiro evento. Ela conta eventos pelo grupo `waf_req` (`if_matched_group`), porque os eventos terminam nas regras filhas e não na 100510.
- A 100560 não bloqueia nada porque o evento de FIM não tem IP de origem; nesse caso a resposta é investigar o host.

## Como funciona a quarentena

[`fortigate-quarantine.py`](wazuh-manager/active-response/fortigate-quarantine.py) recebe o alerta do `wazuh-execd`:

- **add**: valida o `srcip`, confere a allowlist, faz o handshake `check_keys` com o execd (que evita rodar de novo para um IP já bloqueado), registra a ocorrência e calcula a duração do bloqueio, cria o objeto `Wazuh-Block-<ip>` com a data de validade no comentário e o adiciona ao grupo `Wazuh-Quarantine`. Antes de criar, consulta se o objeto e a associação já existem, em vez de presumir pelo código HTTP.
- **delete**: chamado pelo próprio Wazuh quando o `<timeout>` de 300s expira. Se a validade gravada no objeto ainda não passou (reincidente), mantém o bloqueio; senão, remove o membro do grupo e apaga o objeto.
- **--cleanup**: rodado pelo cron a cada 5 minutos. Remove os bloqueios cuja validade já passou. Cobre o caso em que o manager reinicia durante uma quarentena: o execd perde a fila de timeouts e o `delete` nunca acontece.
- **Heartbeat externo** ([`soc-heartbeat.sh`](wazuh-manager/heartbeat/soc-heartbeat.sh)): a cada 5 minutos confere serviços, processos do Wazuh e disco, e avisa o [Healthchecks.io](https://healthchecks.io/). Se os avisos pararem (manager desligado, travado ou sem rede), o alerta sai de fora, por e-mail ou Slack. É o único ponto que nada rodando no próprio manager consegue cobrir.
- **--healthcheck**: também pelo cron. Confere se a API responde com certificado válido e token aceito, se o syslog do FortiGate aponta para o manager e, com `SYSLOG_TLS=true`, se está com TLS. Com o MISP configurado, confere também se a chave do MISP continua aceita. Qualquer falha vira um alerta no Slack (regra 100581). Sem isso, a quarentena pode parar sem que ninguém perceba.

![Grupo Wazuh-Quarantine no FortiGate com um IP bloqueado pelo Wazuh](docs/img/fortigate-quarantine-membros.png)

O bloqueio é temporário de propósito. IP de cliente muda, e um falso positivo com bloqueio permanente vira chamado. Mas quem volta a atacar logo depois de ser liberado fica mais tempo:

| Ocorrência nas últimas 24h | Duração |
|---|---|
| 1ª | 5 min |
| 2ª | 1 h |
| 3ª em diante | 24 h (e alerta 100582 no Slack) |

Durações e janela ficam em `TIERS` e `OFFENSE_WINDOW` no arquivo de configuração. O histórico (`STATE_FILE`) guarda só IP e horários das ocorrências dentro da janela; o resto é apagado a cada gravação. Bloqueios acima de 5 minutos são removidos pelo `--cleanup`, então podem durar até 5 minutos além do previsto.

## Lista de IPs maliciosos (CTI)

As regras 100550/100551 consultam `etc/lists/cti-malicious-ips`, gerada uma vez por dia pelo `--update-cti` a partir de (cada fonte é ligada em `CTI_FEEDS`):

| Fonte | Conteúdo |
|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | redes sequestradas ou operadas por criminosos |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | C2 de botnets (quase vazio desde as operações policiais de 2021 e 2024, mantido por ser confiável) |
| [Emerging Threats](https://rules.emergingthreats.net/blockrules/) | IPs comprometidos reportados |
| [MISP](https://www.misp-project.org/) próprio (opcional) | IPs marcados para detecção (`to_ids`) nos eventos da instância, incluindo os feeds que ela importa |

Durante a geração:

- redes privadas, reservadas e de documentação são descartadas, assim como qualquer coisa que se sobreponha à `ALLOWLIST`;
- o CDB do Wazuh só entende prefixos em fronteira de octeto (/8, /16, /24, /32), então uma /20 vira 16 entradas /24, sem ampliar o bloqueio;
- se uma fonte falhar, as entradas dela da lista anterior são mantidas e sai um alerta (100581);
- entradas manuais ficam em `cti-local` e sempre entram na lista;
- a lista só é regravada (e o Wazuh reiniciado) quando muda, e o `wazuh-analysisd -t` valida antes; se recusar, a versão anterior volta.

A Spamhaus pede que a lista não seja baixada mais de uma vez por hora; uma vez por dia é suficiente. Na primeira execução no laboratório a lista ficou com 14.992 entradas (13.207 da Spamhaus após a expansão para /24, 1.777 da Emerging Threats, 5 do Feodo Tracker). Com o MISP ligado, foi para 39.414 (24.420 do MISP).

### MISP

Com `MISP_URL` definido, a integração funciona nos dois sentidos:

- **Recebe:** a fonte `misp` em `CTI_FEEDS` faz o `--update-cti` ler os IPs (`ip-src`/`ip-dst`) marcados para detecção e alterados nos últimos `MISP_DAYS` dias, em páginas de 10.000, respeitando as warninglists do MISP. Os filtros da lista CTI valem igual: IP privado, IPv6 e o que cruza a `ALLOWLIST` ficam de fora.
- **Devolve:** cada quarentena registra um avistamento (sighting) no MISP, nos indicadores que já tenham aquele IP, com a regra que disparou como origem. Quem consulta o indicador no MISP vê que ele foi visto atacando este ambiente, e o Wazuh gera a 100583. IP que não está no MISP gera só uma linha de log.

O bloqueio no FortiGate vem sempre antes. Se o MISP estiver fora do ar ou recusar a chave, a quarentena acontece do mesmo jeito e a falha vira alerta 100581.

O usuário da integração tem a role `User`, numa organização própria, e a chave aceita conexões só do IP do manager. A chave **não pode** ser *read only*: o avistamento é uma escrita.

## Alertas no Slack e dados pessoais

O [`custom-slack`](wazuh-manager/integrations/custom-slack) monta a mensagem e passa **todo** texto (inclusive a descrição da regra) por um filtro que mascara:

- parâmetros como `password`, `senha`, `token`, `api_key`, `secret`, `session_id`, `cpf`, em query string e em JSON;
- cabeçalhos `Bearer`/`Basic` e JWTs soltos;
- CPF e CNPJ formatados;
- e-mails (fica só o domínio).

Exemplo de um alerta da 100515 no laboratório:

```
Regra 100515 | nível 12
FortiGate WAF: SQLi/XSS (SQL Injection (Extended)) de 192.168.10.101
URL  https://192.168.20.100/login.php?user=admin&password=[REDACTED]&token=[REDACTED]&cpf=[REDACTED]&id=1'%20OR%20'1'='1
```

O payload do ataque continua visível para o analista; só os dados sensíveis somem.

![Alerta da regra 100515 no Slack com a reputação do IP no AbuseIPDB](docs/img/slack-100515-abuseipdb.png)

Para IPs públicos, o alerta também traz a reputação no [AbuseIPDB](https://www.abuseipdb.com/) (score de abuso, número de denúncias, país e provedor), o que ajuda a separar um scanner conhecido de um ataque direcionado. IPs privados nunca são consultados, cada IP é consultado no máximo uma vez a cada 24 h (cache), e se a consulta falhar o alerta sai do mesmo jeito, sem esse campo. A chave fica em `/var/ossec/etc/abuseipdb.key`; sem o arquivo, a consulta simplesmente não acontece. Mais detalhes em [`docs/LGPD.md`](docs/LGPD.md).

## Instalação

### FortiGate

Os comandos estão em [`fortigate/cli-configuration.txt`](fortigate/cli-configuration.txt). Resumo:

1. Fuso horário e NTP.
2. Certificados de servidor (`CA:FALSE`) para o site e para a interface de gestão, e perfil de inspeção SSL de **entrada** (`server-cert-mode replace`).
3. Perfil WAF próprio, clonado do `default`.
4. Grupo `Wazuh-Quarantine` e política de `deny` **acima** da política que libera o tráfego.
5. Usuário de API com perfil restrito a objetos de endereço e `trusthost` só com o IP do manager.
6. CA do servidor de syslog importada e syslog com TLS (`mode reliable`, `enc-algorithm high`, porta 6514), em formato padrão (key=value).

### Servidor web (zhost)

Esconda a versão do Apache, senão o próprio WAF bloqueia as respostas por "Information Disclosure":

```bash
sudo sed -i 's/^ServerTokens .*/ServerTokens Prod/; s/^ServerSignature .*/ServerSignature Off/' /etc/apache2/conf-available/security.conf
sudo a2enconf security && sudo systemctl reload apache2
```

Mescle [`wazuh-agent/ossec.conf`](wazuh-agent/ossec.conf) com a configuração do agente e reinicie com `sudo systemctl restart wazuh-agent`.

### Wazuh Manager

**Syslog com TLS.** O Wazuh não recebe syslog com TLS; o rsyslog recebe na porta 6514 e grava num arquivo que o Wazuh lê. Os arquivos estão em [`wazuh-manager/rsyslog/`](wazuh-manager/rsyslog/).

```bash
sudo apt-get install -y rsyslog rsyslog-gnutls

# CA do laboratório e certificado do servidor de syslog (SAN com o IP do manager na DMZ)
sudo install -d -m 750 -o root -g syslog /etc/rsyslog-tls
cd /tmp && umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 1825 -sha256 -keyout ca.key -out ca.crt -subj "/CN=Lab Syslog CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=wazuh-syslog"
printf 'subjectAltName=IP:192.168.20.200\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 -sha256 -extfile server.ext -out server.crt
sudo install -o root -g syslog -m 644 ca.crt server.crt /etc/rsyslog-tls/
sudo install -o root -g syslog -m 640 server.key /etc/rsyslog-tls/
sudo install -o root -g root -m 600 ca.key /root/syslog-ca.key   # guardada para renovar o certificado
cp ca.crt ~/syslog-ca.crt                                         # vai para o FortiGate
rm -f ca.key server.key server.csr server.ext ca.srl ca.crt server.crt; umask 022; cd -

# rsyslog, AppArmor e rotação
sudo install -d -o syslog -g adm -m 750 /var/log/fortigate
sudo install -m 644 wazuh-manager/rsyslog/10-fortigate-tls.conf /etc/rsyslog.d/
sudo install -m 644 wazuh-manager/rsyslog/apparmor-local-rsyslogd /etc/apparmor.d/local/usr.sbin.rsyslogd
sudo install -m 644 wazuh-manager/rsyslog/fortigate.logrotate /etc/logrotate.d/fortigate
sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd
sudo rsyslogd -N1 && sudo systemctl restart rsyslog
sudo touch /var/log/fortigate/fortigate.log && sudo chown syslog:adm /var/log/fortigate/fortigate.log
```

O arquivo precisa existir antes de o Wazuh reiniciar: se não existir, o logcollector registra erro e só volta a tentar depois.

**Regras, active response e integração:**

```bash
# regras e lista CTI
sudo cp wazuh-manager/rules/local_rules.xml /var/ossec/etc/rules/
sudo install -o root -g wazuh -m 660 wazuh-manager/lists/cti-local /var/ossec/etc/lists/

# active response
sudo install -o root -g wazuh -m 750 wazuh-manager/active-response/fortigate-quarantine.py /var/ossec/active-response/bin/
sudo install -o root -g wazuh -m 640 wazuh-manager/active-response/fortigate-quarantine.conf.example /var/ossec/etc/fortigate-quarantine.conf
sudo install -o root -g wazuh -m 640 fgt-mgmt-srv.crt /var/ossec/etc/fortigate-ca.pem   # certificado da gestão do FortiGate
sudo nano /var/ossec/etc/fortigate-quarantine.conf   # FGT_URL, FGT_TOKEN, ALLOWLIST, SYSLOG_SERVER

# decoder do log do script (para os alertas de falha da integração)
sudo install -o root -g wazuh -m 660 wazuh-manager/decoders/fortigate_quarantine_decoder.xml /var/ossec/etc/decoders/

# limpeza de bloqueios vencidos e verificação de saúde
printf '%s\n' \
  '*/5 * * * * root /var/ossec/active-response/bin/fortigate-quarantine.py --cleanup --healthcheck' \
  '23 6 * * * root /var/ossec/active-response/bin/fortigate-quarantine.py --update-cti' \
  | sudo tee /etc/cron.d/fortigate-quarantine

# primeira geração da lista CTI (precisa de acesso à internet)
sudo /var/ossec/active-response/bin/fortigate-quarantine.py --update-cti

# integração Slack
sudo install -o root -g wazuh -m 750 wazuh-manager/integrations/custom-slack /var/ossec/integrations/

# MISP (opcional): certificado do MISP e chave do usuário da integração.
# A chave é digitada sem eco e não fica no histórico do shell.
scp usuario@IP_DO_MISP:/caminho/do/cert.pem /tmp/misp-ca.pem
sudo install -o root -g wazuh -m 644 /tmp/misp-ca.pem /var/ossec/etc/misp-ca.pem && rm -f /tmp/misp-ca.pem
sudo bash -c 'read -rsp "Chave MISP: " K; echo; umask 027; printf %s "$K" > /var/ossec/etc/misp.key; chgrp wazuh /var/ossec/etc/misp.key; chmod 640 /var/ossec/etc/misp.key'
sudo nano /var/ossec/etc/fortigate-quarantine.conf   # MISP_URL e ",misp" no CTI_FEEDS

# reputação no AbuseIPDB (opcional): chave em arquivo e diretório do cache
sudo install -o root -g wazuh -m 640 /dev/null /var/ossec/etc/abuseipdb.key
sudo nano /var/ossec/etc/abuseipdb.key        # cole só a chave, sem aspas
sudo install -d -o wazuh -g wazuh -m 750 /var/ossec/var/abuseipdb
```

**MISP.** O laboratório usa o [misp-docker](https://github.com/MISP/misp-docker) oficial numa VM própria na rede de gestão (2 vCPU, 4 GB de RAM, 40 GB de disco, mínimo recomendado). Pontos que não estão no guia do projeto:

- o nginx do container roda com UID/GID 101 e não sobe se não conseguir ler a chave TLS: `chgrp 101 ssl/key.pem && chmod 640 ssl/key.pem`;
- habilitar um feed e ligar o *caching* não cria eventos: é preciso o *fetch*. Os feeds com IPs foram o Feodo Tracker e o blocklist.de; o CIRCL OSINT, que traz anos de eventos, ficou de fora por causa da memória;
- nos feeds de lista (freetext), ligue o *delta merge*, para que o IP que sai da lista de origem também saia do MISP;
- usuário `wazuh@...` com role `User`, chave com o IP do manager em *Allowed IPs*, sem *read only* e com expiração.

- desligue o envio de e-mail do MISP (ou o *autoalert* dos usuários) antes de importar qualquer feed de eventos: cada evento publicado vira uma notificação.

Para buscar os feeds todo dia antes do `--update-cti` (das 6h23), na VM do MISP. Use os IDs dos feeds (os da tela de Feeds), não `all`: com `all`, qualquer feed habilitado por engano é importado inteiro.

```bash
FEEDS="12 19"   # Feodo Tracker e blocklist.de no laboratório
echo "53 5 * * * root cd /opt/misp-docker && for f in $FEEDS; do docker compose exec -T --user www-data misp-core /var/www/MISP/app/Console/cake Server fetchFeed 1 \$f; done >/dev/null 2>&1" \
  | sudo tee /etc/cron.d/misp-feeds
```

**Heartbeat externo.** No [Healthchecks.io](https://healthchecks.io/), crie um check com período de 5 minutos e tolerância (grace) de 10 minutos, para não alertar durante reinícios planejados, e ligue a notificação ao canal desejado. Depois:

```bash
sudo install -o root -g root -m 750 wazuh-manager/heartbeat/soc-heartbeat.sh /usr/local/sbin/
sudo install -o root -g root -m 600 wazuh-manager/heartbeat/soc-heartbeat.conf.example /etc/soc-heartbeat.conf
sudo nano /etc/soc-heartbeat.conf      # HC_URL com a URL de ping do check
echo '*/5 * * * * root /usr/local/sbin/soc-heartbeat.sh' | sudo tee /etc/cron.d/soc-heartbeat
```

**Retenção** (prazos e motivos em [`docs/LGPD.md`](docs/LGPD.md#retenção)):

```bash
# manager: limpeza diária dos arquivos locais e rotação dos logs da automação
sudo install -o root -g root -m 750 wazuh-manager/retention/soc-retencao.sh /usr/local/sbin/
sudo install -o root -g wazuh -m 640 wazuh-manager/retention/soc-retencao.conf.example /var/ossec/etc/soc-retencao.conf
sudo install -m 644 wazuh-manager/retention/wazuh-logs.logrotate /etc/logrotate.d/wazuh-soc
echo '41 7 * * * root /usr/local/sbin/soc-retencao.sh' | sudo tee /etc/cron.d/soc-retencao

# indexer: políticas de ciclo de vida (pede a senha do admin do indexer a cada comando).
# Use o endereço que aparece em network.host no opensearch.yml: o certificado do
# indexer é emitido para ele, e "localhost" falha na verificação.
CA=/etc/wazuh-indexer/certs/root-ca.pem
for p in wazuh-retencao:ism-wazuh-retencao.json wazuh-curto:ism-wazuh-curto.json; do
  sudo curl -s --cacert $CA -u admin -X PUT "https://127.0.0.1:9200/_plugins/_ism/policies/${p%%:*}" \
    -H 'Content-Type: application/json' -d @"wazuh-manager/retention/${p#*:}"; echo
done
# aplica também aos índices que já existem
sudo curl -s --cacert $CA -u admin -X POST "https://127.0.0.1:9200/_plugins/_ism/add/wazuh-alerts-*" \
  -H 'Content-Type: application/json' -d '{"policy_id":"wazuh-retencao"}'; echo
sudo curl -s --cacert $CA -u admin -X POST "https://127.0.0.1:9200/_plugins/_ism/add/wazuh-monitoring-*,wazuh-statistics-*" \
  -H 'Content-Type: application/json' -d '{"policy_id":"wazuh-curto"}'; echo
```

Inclua o bloco de [`wazuh-manager/ossec.conf`](wazuh-manager/ossec.conf) no `/var/ossec/etc/ossec.conf` com a URL real do webhook. Num disco pequeno como o do laboratório (38 GB), desligue também a detecção de vulnerabilidades, que este projeto não usa: a base dela passa de 10 GB e lotou o disco uma vez (detalhes em [`docs/ARQUITETURA.md`](docs/ARQUITETURA.md#problemas-encontrados)).

```bash
sudo sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s|<enabled>yes</enabled>|<enabled>no</enabled>|' /var/ossec/etc/ossec.conf
```

Aplique o patch no decoder padrão do FortiGate (ver [Decoder do FortiGate](#decoder-do-fortigate)) e reinicie:

```bash
sudo python3 wazuh-manager/decoders/patch-fortigate-decoder.py
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

### Decoder do FortiGate

O decoder padrão do Wazuh para o FortiGate extrai cada campo procurando `chave=` em qualquer ponto da linha, inclusive dentro do valor da URL e do User-Agent. Uma URL com `?user=<caracteres especiais>` preenche o usuário do evento com esse texto, e o analysisd recusa o active response (`Invalid username ... Possible logging attack`): **o ataque é detectado, mas o IP não vai para a quarentena**. O teste de regressão encontrou isso no cenário de SQLi.

O [`patch-fortigate-decoder.py`](wazuh-manager/decoders/patch-fortigate-decoder.py) gera uma cópia do decoder em `etc/decoders`, desativa o original com `decoder_exclude` e corrige dois pontos: o campo `user` vira `fgt_user` (que o analysisd não valida) e as chaves que as regras usam (`srcip`, `dstip`, `type`, `subtype`, `direction`, `action`) passam a exigir um espaço antes, como um campo de verdade. O arquivo do Wazuh não é redistribuído aqui; o script o altera no próprio manager. **Rode de novo depois de atualizar o Wazuh** (`--check` confere); se esquecer, o teste de regressão acusa na rodada seguinte.

## Testes

Testes dos scripts e validação dos XML, sem Wazuh nem FortiGate:

```bash
python3 -m unittest discover -s tests -v
python3 tests/check_xml.py
```

Para testar o caminho do syslog com TLS sem o FortiGate, no manager:

```bash
python3 tests/send-tls-syslog.py --ca ~/syslog-ca.crt --srcip 192.0.2.50
```

O CI (GitHub Actions) roda esses dois a cada push e faz uma varredura de segredos com o [gitleaks](https://github.com/gitleaks/gitleaks) no histórico inteiro. As únicas exceções, em [`.gitleaks.toml`](.gitleaks.toml), são os valores falsos usados nos testes.

Regras: use o `wazuh-logtest` com uma linha real de log (capture com `tcpdump -A -n -i any udp port 514`).

Cenários de ataque, a partir do Kali, cada um saindo de um IP diferente:

```bash
sudo ./tests/run-scenarios.sh 192.168.20.100 eth0
```

Os mesmos cenários rodam toda semana como teste de regressão, com conferência automática no manager e alerta se uma detecção, quarentena ou remoção falhar: ver [`tests/regressao/`](tests/regressao/README.md).

Os resultados da validação e os problemas encontrados no caminho estão em [`docs/ARQUITETURA.md`](docs/ARQUITETURA.md#validação).

## Painel no Wazuh Dashboard

Um painel pronto para importar mostra, no período: ataques, quarentenas, falhas da automação, alertas por regra no tempo, origens mais ativas, técnicas ATT&CK, assinaturas do WAF e os últimos eventos da automação. Arquivo e passos em [`wazuh-manager/dashboards/`](wazuh-manager/dashboards/README.md).

## Métricas (Zabbix)

O heartbeat diz se o manager está de pé; o Zabbix mostra a tendência: disco, memória, eventos por segundo, uso das filas do Wazuh, descartes, agentes conectados, falhas da automação e tamanho da lista CTI. Os alarmes vão para o mesmo canal do Slack. Instalação e desenho em [`monitoring/zabbix/`](monitoring/zabbix/README.md).

## Backup e restauração

Backup diário de cada VM, cifrado para uma chave pública com `openssl cms`: as VMs cifram, mas só a chave privada, guardada fora delas, abre o arquivo. Entram a configuração do FortiGate (pela API), a configuração e o estado do manager e os bancos do MISP e do Zabbix. Uma tarefa agendada numa máquina externa puxa os arquivos com uma chave SSH que só lê e verifica se abrem; o Zabbix alarma se o backup atrasar ou encolher. As VMs aceitam SSH só por chave. A restauração do banco do MISP foi testada num MariaDB temporário. Detalhes em [`backup/`](backup/README.md).

## Cobertura MITRE ATT&CK

As regras cobrem reconhecimento, exploração da aplicação web, execução de comandos, força bruta e web shell; as cinco primeiras com quarentena automática e validação semanal. As lacunas mais relevantes para um servidor web (C2 de saída, varredura de portas, download de ferramentas, escalada de privilégio, negação de serviço) estão listadas com o caminho para cobri-las em [`docs/COBERTURA-ATTACK.md`](docs/COBERTURA-ATTACK.md), com uma camada para o ATT&CK Navigator.

## Operação

O [`docs/RUNBOOK.md`](docs/RUNBOOK.md) diz o que fazer quando cada alerta chega: o que significa, como confirmar e como resolver, incluindo falso positivo na quarentena, cada tipo de falha da automação (100581), fila do agente cheia (203), disco cheio e heartbeat em "down". Os casos que aconteceram no laboratório estão marcados.

O histórico de versões está no [`CHANGELOG.md`](CHANGELOG.md).

## Limitações conhecidas

- O bloqueio é reativo: a primeira requisição do atacante chega ao WAF e gera o log que dispara a regra. A lista CTI só antecipa o bloqueio para IPs já conhecidos.
- Só IPv4. IPv6 está fora do escopo do projeto: o laboratório não usa IPv6, e o script ignora (e registra) alertas com origem IPv6.
- Assinaturas de WAF não pegam tudo: `?cmd=id` passou pelo WAF no laboratório e só foi detectado no log do Apache (100561). Por isso as duas camadas.
- O rsyslog só aceita conexões do FortiGate e do próprio manager (`$AllowedSender`). Uma origem aberta ali permitiria que qualquer máquina injetasse eventos e provocasse quarentena.
- O heartbeat depende de um serviço externo e de saída para a internet. Sem internet, ele alerta como se o manager tivesse caído, o que no caso é correto: os alertas do Slack também não sairiam.
- O envio com TLS a partir do FortiGate não foi testado no laboratório: a VM usa licença de avaliação, que só permite criptografia fraca e recusou a importação da CA. O restante do caminho (TLS até o rsyslog, arquivo, Wazuh, regra e quarentena) foi validado com [`tests/send-tls-syslog.py`](tests/send-tls-syslog.py), que simula o FortiGate. Nessa VM o lab segue com syslog UDP e `SYSLOG_TLS=false`.
- Os IPs do MISP entram na lista CTI uma vez por dia; um indicador novo só passa a bloquear na atualização seguinte. O avistamento, por outro lado, é registrado na hora da quarentena.
- O patch do decoder do FortiGate precisa ser reaplicado a cada atualização do Wazuh. O teste de regressão detecta a falta, mas só na rodada seguinte.
- Num laboratório em notebook, a suspensão do host congela as VMs: o cron não roda e os timeouts do execd atrasam. Em servidor, isso não acontece.
- O reinício diário do Wazuh para recarregar a lista CTI interrompe a análise por alguns segundos e descarta os timeouts pendentes do active response (o `--cleanup` cobre esse caso).

## Roadmap

- Snapshots do `wazuh-indexer` num repositório externo, para que o histórico de alertas também sobreviva à perda do manager.

Outras ideias para um ambiente de produção estão em [`docs/ARQUITETURA.md`](docs/ARQUITETURA.md#o-que-mudaria-em-produção).

## Estrutura

```
fortigate/            comandos CLI do FortiGate
wazuh-manager/
  rules/              regras locais
  decoders/           decoder do log do script de quarentena
  rsyslog/            recepção do syslog com TLS, AppArmor e rotação
  retention/          retenção: políticas ISM do indexer, limpeza do manager e logrotate
  heartbeat/          heartbeat externo do manager
  lists/              entradas manuais da lista CTI (cti-local)
  active-response/    script de quarentena + config de exemplo
  integrations/       integração Slack
  ossec.conf          trechos para o ossec.conf do manager
wazuh-agent/          configuração do agente no servidor web
backup/               backup cifrado das VMs, puxador para Windows e procedimento de restauração
monitoring/zabbix/    métricas: compose do Zabbix, exportador do Wazuh, template e alerta no Slack
docs/                 arquitetura, validação, LGPD, runbook e cobertura ATT&CK
tests/                testes dos scripts, validação dos XML, roteiro de ataque e teste de regressão
.github/workflows/    CI: testes, XML e varredura de segredos
```

## Licença

[MIT](LICENSE).
