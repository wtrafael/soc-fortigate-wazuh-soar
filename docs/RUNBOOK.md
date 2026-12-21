# Runbook de operação

O que fazer quando um alerta chega. Cada seção diz o que o alerta significa, como confirmar e como resolver. Os casos marcados com **(caso real)** aconteceram no laboratório e estão descritos em [`ARQUITETURA.md`](ARQUITETURA.md#problemas-encontrados).

Comandos no manager, salvo indicação contrária. Os IPs de exemplo são de documentação (RFC 5737).

## Onde olhar primeiro

```bash
# Tudo o que a automação fez ou tentou (quarentena, CTI, MISP, healthcheck, retenção, heartbeat)
sudo tail -30 /var/ossec/logs/active-responses.log

# Só as falhas
sudo grep ' erro:' /var/ossec/logs/active-responses.log | tail -10

# Alertas do projeto nas últimas linhas
sudo tail -500 /var/ossec/logs/alerts/alerts.json | jq -c 'select(.rule.id|startswith("1005")) | {t:.timestamp[11:19], id:.rule.id, lvl:.rule.level, src:.data.srcip}'

# Envios ao Slack
sudo tail -10 /var/ossec/logs/integrations.log

# Disco e serviços
df -h / /var
sudo /var/ossec/bin/wazuh-control status
```

No FortiGate: `show firewall addrgrp Wazuh-Quarantine`.

## Ataques e quarentena

### 100515, 100517, 100520, 100550, 100551, 100561, 100570: IP em quarentena

**Significa:** um ataque foi detectado e o IP de origem entrou no grupo `Wazuh-Quarantine`. Sai sozinho após 5 min, 1 h ou 24 h, conforme a reincidência.

**Confirmar:**

```bash
sudo grep "add 203.0.113.7" /var/ossec/logs/active-responses.log | tail -3
```

A linha mostra a ocorrência e a duração do bloqueio. Para o motivo, veja o alerta no dashboard ou no Slack.

**Se for falso positivo** (cliente legítimo, ferramenta interna, parceiro):

1. Tire o bloqueio no FortiGate:
   ```
   config firewall addrgrp
     edit Wazuh-Quarantine
       unselect member Wazuh-Block-203.0.113.7
     next
   end
   config firewall address
     delete Wazuh-Block-203.0.113.7
   end
   ```
2. Zere o histórico de reincidência do IP, para a próxima ocorrência não começar em 1 h:
   ```bash
   sudo /var/ossec/framework/python/bin/python3 -c 'import json,sys; p="/var/ossec/var/fortigate-quarantine/offenses.json"; d=json.load(open(p)); d.pop(sys.argv[1], None); json.dump(d, open(p, "w"))' 203.0.113.7
   ```
3. Se o IP nunca deve ser bloqueado, acrescente-o à `ALLOWLIST` em `/var/ossec/etc/fortigate-quarantine.conf`. Vale na próxima execução, sem reiniciar.
4. Se a regra errou, ajuste a regra, não a allowlist. Um IP liberado para sempre é uma porta aberta.

**Se o IP continuar acessando com o alerta disparando:** a quarentena não está fazendo efeito. Confira a ordem das políticas no FortiGate: a política de bloqueio precisa estar **acima** da que libera o tráfego **(caso real)**.

### 100582: IP reincidente

**Significa:** terceira ocorrência do mesmo IP em 24 h, com bloqueio de 24 h.

**Ação:** veja se é um atacante insistente ou um falso positivo recorrente, por exemplo uma ferramenta de monitoramento que dispara a mesma regra. No segundo caso, siga o roteiro de falso positivo acima. Para um atacante persistente, considere uma entrada em `cti-local`, que entra na lista CTI na próxima atualização.

### 100583: IP já era indicador no MISP

**Significa:** o IP bloqueado já constava no MISP, e o avistamento foi registrado. Só registro, sem Slack.

**Ação:** nenhuma imediata. Serve para priorizar a investigação: um atacante conhecido em feeds tende a ser automatizado.

### 100560: arquivo novo em `/var/www/html`

**Significa:** o FIM viu um arquivo executável novo no site. Pode ser um web shell. Não há bloqueio automático, porque o evento não tem IP de origem.

**Ação:**

1. No servidor web, veja o arquivo, o dono e a hora: `ls -la --time-style=full-iso <arquivo>`.
2. Cruze a hora com o `access.log` do Apache para achar a requisição que o criou.
3. Se não foi um deploy legítimo, isole o servidor e trate como incidente: preserve o arquivo para análise antes de apagar.

### 100516: scanner

**Significa:** User-Agent de ferramenta automatizada, bloqueado pelo WAF. Sozinho não gera quarentena; repetido, vira 100520.

**Ação:** nenhuma, salvo se for uma ferramenta interna autorizada. Nesse caso, combine uma origem fixa e coloque-a na `ALLOWLIST`.

## Falhas da automação (100581)

Um alerta a cada 30 min, no máximo, enquanto a falha durar. O texto depois de `erro:` diz qual parte falhou.

| Mensagem contém | Causa provável | Como resolver |
|---|---|---|
| `No route to host`, `timed out` (quarentena ou healthcheck) | IP de gestão do FortiGate mudou ou a interface caiu **(caso real)** | `FGT_URL` no `.conf` e IP fixo na interface de gestão |
| `HTTP 401` | token da API revogado ou expirado | `execute api-user generate-key wazuh-soar` no FortiGate e novo `FGT_TOKEN` |
| `HTTP 403` (FortiGate) | IP do manager fora do `trusthost` do usuário de API, ou perfil sem permissão | `trusthost` e `accprofile` no FortiGate |
| `CERTIFICATE_VERIFY_FAILED` (FortiGate) | certificado de gestão do FortiGate trocado | copiar o certificado novo para `CA_FILE` |
| `syslog do FortiGate em X, esperado Y` | syslog apontando para outro IP **(caso real)** | `config log syslogd setting` → `set server` com o IP do manager |
| `syslog do FortiGate sem TLS` | syslog voltou para UDP | reconfigurar o TLS, ou `SYSLOG_TLS=false` se for decisão consciente |
| `cti: falha ao baixar` (timeout, HTTP) | fonte fora do ar ou sem internet; a lista anterior é mantida | esperar a próxima execução; se persistir, `curl` na URL a partir do manager |
| `cti: falha ao baixar` com `CERTIFICATE_VERIFY_FAILED` | o Python do Wazuh não acha as CAs do sistema **(caso real)** | conferir `/etc/ssl/certs/ca-certificates.crt` |
| `entradas passam do limite` | uma fonte cresceu demais; lista anterior mantida | ver qual fonte e, se for legítimo, subir `CTI_MAX_ENTRIES` |
| `wazuh-analysisd -t recusou a lista nova` | arquivo CDB inválido; versão anterior restaurada | `wazuh-analysisd -t` mostra a linha; geralmente entrada manual mal formatada em `cti-local` |
| `misp: ... You do not have permission` | chave do MISP marcada como *read only* **(caso real)** | editar a chave no MISP e desligar *read only* |
| `misp: ... HTTP 403` ou `Authentication` | chave do MISP expirada, apagada ou IP fora de *Allowed IPs* | nova chave em `/auth_keys/add/<id>` e regravar `/var/ossec/etc/misp.key` |
| `misp: ... resposta inesperada` | mudança na API do MISP | ver a mensagem; o bloqueio no FortiGate não é afetado |
| `soc-retencao: ... inválido` ou `abaixo do mínimo` | erro no `soc-retencao.conf`; nada foi apagado | corrigir o valor (mínimo 7 dias) |
| `heartbeat: disco ... em 9x%` | disco do manager enchendo **(caso real)** | ver a seção "Disco cheio" |
| `heartbeat: serviço X` ou `processo X parado` | serviço ou daemon do Wazuh caído | `systemctl status X` e `journalctl -u X -n 50` |
| `heartbeat: não foi possível avisar o serviço externo` | manager sem internet ou URL de ping errada | `curl` na URL a partir do manager |

## Alertas padrão do Wazuh que importam aqui

### 203: Agent event queue is full

**Significa:** o buffer de um agente lotou, e eventos estão sendo **descartados**. Um ataque pode passar sem análise.

**Diagnóstico, nesta ordem:**

1. **Disco do manager** (`df -h /`). Manager sem disco não processa, e a fila dos agentes enche. Foi a causa no laboratório: o 203 era sintoma **(caso real)**.
2. **Manager fora do ar ou reiniciando.** Depois de um reinício, o agente esvazia o que acumulou e pode gerar alguns 203 por meia hora. Se parar sozinho, não há o que fazer.
3. **Agente gerando eventos demais.** Se os 203 continuam com o manager saudável, veja qual log cresceu no agente. Só depois de entender a causa considere aumentar `<client_buffer>` no agente.

### Disco cheio no manager

```bash
df -h / /var
sudo du -xh --max-depth=2 /var 2>/dev/null | sort -rh | head -15
```

| Onde | Normal | Se estiver grande |
|---|---|---|
| `/var/ossec/queue/vd*` | não existe com a detecção de vulnerabilidades desligada | desligar o módulo e apagar com o Wazuh parado **(caso real)** |
| `/var/ossec/logs/archives` | quase vazio (`logall` desligado) | confirmar `logall` e a retenção do `soc-retencao.sh` |
| `/var/lib/wazuh-indexer` | cresce com os alertas, limitado pela ISM | conferir se as políticas ISM estão aplicadas |
| `/var/log/fortigate` | 7 dias de syslog | conferir o `logrotate` |

Limpezas sempre seguras: `journalctl --vacuum-size=200M` e `apt-get clean`. **Não apague nada em `/var/ossec/queue` com o Wazuh rodando**: parte da pasta é estado vivo, como as bases dos agentes e do FIM.

## Avisos de fora do manager

### Healthchecks.io em "down"

**Significa:** o manager parou de avisar. Ou está desligado, travado ou sem rede, ou o cron parou.

1. O manager responde a ping e SSH? Se não, é a VM ou a rede.
2. Se responde: `grep soc-heartbeat /var/log/syslog | tail` e `ls -l /etc/cron.d/soc-heartbeat`.
3. Rode o script na mão: `sudo /usr/local/sbin/soc-heartbeat.sh; echo $?`.

Um "down" logo seguido de "up" durante um reinício planejado é esperado, e por isso a tolerância é de 10 minutos.

### Slack silencioso

Nenhum alerta chegando também é um problema. Para testar o caminho inteiro:

```bash
sudo tail -5 /var/ossec/logs/integrations.log
```

- `erro: HTTPError`: webhook revogado no Slack; gere outro e atualize o `<hook_url>` no `ossec.conf`.
- Nenhuma linha recente com alerta de nível ≥ 9 no `alerts.json`: o problema está antes, na coleta. Veja se o syslog do FortiGate está chegando, com `tail /var/log/fortigate/fortigate.log`.

### Enxurrada de e-mails do MISP

**Significa:** o MISP está importando eventos de um feed e mandando uma notificação por evento publicado **(caso real)**.

1. Em *Feeds*, desabilite o feed que não deveria estar ligado.
2. Na VM do MISP, interrompa a importação com `docker compose restart misp-core`.
3. Desligue o *autoalert* dos usuários e, se possível, o envio de e-mail da instância.
4. Confira se a lista CTI não inchou: o `--update-cti` seguinte registra o número de entradas por fonte.

## Alarmes do Zabbix

Chegam no mesmo canal do Slack, com o prefixo `Zabbix` e a severidade. Os do Wazuh vêm do template [`monitoring/zabbix`](../monitoring/zabbix/README.md).

| Alarme | O que fazer |
|---|---|
| Wazuh analysisd descartando eventos | Eventos estão sendo perdidos. Veja primeiro o disco e a fila de eventos; depois, qual agente ou log aumentou o volume (o mesmo caminho do alerta 203). |
| Wazuh remoted descartando mensagens | Igual ao anterior, mas na recepção: o manager não aguenta o que os agentes mandam. |
| Fila de eventos acima de 70% | Ainda sem perda. Veja os gráficos de eventos por segundo: pico pontual (ataque, reinício de agente) ou crescimento contínuo. |
| Wazuh analysisd parado | `wazuh-control status` e `tail /var/ossec/logs/ossec.log`. Se o heartbeat também acusou, é o manager inteiro. |
| Nenhum agente conectado | O servidor web perdeu o manager: FIM e logs do Apache não chegam. `systemctl status wazuh-agent` no servidor web. |
| Lista CTI encolheu mais de 50% | Veja a última linha `cti:` do `active-responses.log`: qual fonte caiu. Se foi o MISP, veja os feeds dele. |
| Métricas não chegam | Agente do Zabbix ou cron do `wazuh-metrics.sh` parados no manager. |
| Active checks are not available | O agente do host parou de falar com o Zabbix: host desligado, agente parado ou rede. |
| Teste de regressão das detecções sem sucesso há mais de 8 dias | Veja as últimas linhas `soc-regressao` no `active-responses.log`. Sem nenhuma linha recente, o Kali não rodou os cenários (estava desligado?). Com `erro`, siga a seção "Teste de regressão falhou". |
| Backup do SOC atrasado (mais de 26 h) | `grep -a soc-backup /var/log/syslog` na VM (no manager, também no `active-responses.log`). Causas comuns: certificado ausente em `/etc/soc-backup`, dump falhando porque o container do banco está parado, disco cheio, token do FortiGate revogado (`FortiGate respondeu HTTP 401`). |
| Backup do SOC encolheu mais de 50% | Compare o `MANIFESTO.txt` dos dois últimos backups. No MISP, uma limpeza grande de eventos explica; um dump cortado, não. |
| Espaço em disco (template do Linux) | Ver a seção "Disco cheio". Na VM do MISP, confira com `vgs` se sobrou espaço livre no LVM **(caso real)**. |

Um alarme que não chega ao Slack aparece com ícone vermelho na coluna *Actions* do problema; o motivo está em *Reports → Action log* **(caso real)**. Se chega o alarme e não chega o "resolvido", falta uma linha em *Recovery operations* na ação **(caso real)**.

O *Action log* mostra o campo *Send to* de cada envio. Por isso a URL do webhook fica no tipo de mídia e não ali; não compartilhe prints dessa tela sem conferir **(caso real)**.

## Restauração

O procedimento completo está em [`backup/README.md`](../backup/README.md#restauração). Na pressa, lembre:

- A chave privada não está em nenhuma VM: ela vem do cofre ou da máquina dos backups.
- Restaure o manager numa VM com a **mesma versão** do Wazuh (está no `MANIFESTO.txt`).
- O banco do MISP leva cerca de 1 min 30 s para importar no laboratório (dump de 150 MB compactado).
- Material decifrado tem todos os segredos: apague com `shred -u` (Linux) ou `Remove-Item` (Windows) logo depois.

## Teste de regressão falhou

A linha `soc-regressao: erro:` diz o que faltou.

| Faltou | Onde olhar |
|---|---|
| uma regra (`100515 de 192.168.10.101`) | O evento chegou? `grep 192.168.10.101 /var/log/fortigate/fortigate.log`. Chegou e não gerou a regra: `wazuh-logtest` com a linha; uma atualização do Wazuh pode ter mudado o decoder ou as regras padrão em que as nossas se apoiam. |
| a quarentena de um IP com a regra presente | `ossec.log` no horário: `Invalid username ... Possible logging attack` indica que o patch do decoder se perdeu (rode `patch-fortigate-decoder.py --check`) **(caso real)**. Sem nada lá, veja se o execd está rodando. |
| a remoção da quarentena | O execd atrasou os timeouts. Se o resultado veio como `aviso` (relógio saltou), foi suspensão da VM **(caso real)**. Senão, confira se o `--cleanup` do cron está rodando (`grep CRON /var/log/syslog`). |

## Acesso e backup externo

| Sintoma | O que fazer |
|---|---|
| Sem acesso SSH a uma VM | O login é só por chave. Entre pelo console do VMware; para liberar senha temporariamente, apague `/etc/ssh/sshd_config.d/00-somente-chave.conf` e `systemctl reload ssh` (e recoloque depois). |
| Pasta do dia sem backup no Windows | Veja o `get-socbackup.log`. Sem execução nova no log, a tarefa não rodou: confira o evento 325 (fila) no histórico do Agendador e se a tarefa permite bateria **(caso real)**. Com `sftp falhou`, a VM estava desligada ou a chave foi removida do `authorized_keys`. |
| `Server accepts key` seguido de `Permission denied` | A chave pede frase-senha e o modo é não interativo **(caso real)**. `ssh-keygen -y -f <chave>` não pode pedir senha. |

## Manutenção periódica

| Quando | O quê |
|---|---|
| Antes de expirar | token da API do FortiGate, chave do MISP, certificados (gestão do FortiGate, syslog TLS, MISP) |
| Mensal | `grep ' erro:'` no `active-responses.log` para falhas que se resolveram sozinhas; tamanho do disco |
| A cada mudança de regra | `wazuh-logtest` com uma linha real e `python3 -m unittest discover -s tests` |
| Trimestral | teste de restauração: um arquivo do manager por hash e o banco do MISP num MariaDB temporário |
| A cada mudança no FortiGate | `--healthcheck` na mão e um cenário do `run-scenarios.sh` |
