# Segurança

## Segredos

Nenhum token, senha ou URL de webhook real deve entrar no repositório. Os valores ficam em:

| Segredo | Arquivo no servidor | Permissão |
|---|---|---|
| Token da API do FortiGate | `/var/ossec/etc/fortigate-quarantine.conf` | `root:wazuh 640` |
| URL do webhook do Slack | `/var/ossec/etc/ossec.conf` | padrão do Wazuh |
| Chave do AbuseIPDB | `/var/ossec/etc/abuseipdb.key` | `root:wazuh 640` |
| Chave da API do MISP | `/var/ossec/etc/misp.key` | `root:wazuh 640` |
| URL de ping do Healthchecks.io | `/etc/soc-heartbeat.conf` | `root:root 600` |
| Senha do banco do Zabbix | `/opt/zabbix/.env` | `root:root 600` |
| Chave privada do backup | só no cofre e na máquina dos backups | nunca nas VMs |
| Token da API de backup do FortiGate | `/etc/soc-backup/fgt-backup.token` (manager) | `root:root 600` |
| Senha do backup do FortiGate | `/etc/soc-backup/fgt-backup.pass` (manager) e cofre | `root:root 600` |
| Chave SSH de administração | máquina do administrador, com frase-senha | agente do SSH |
| Chave SSH de backup | máquina dos backups, sem frase-senha | restrita no servidor a sftp somente leitura, a partir de um IP |
| Chave PSK do agente do Zabbix | `/etc/zabbix/zabbix_agent2.psk` (cada host) | `zabbix:zabbix 400` |
| Senha do `Admin` e URL do webhook no Zabbix | banco do Zabbix (parâmetro `url` do tipo de mídia) | só Super admin |

Antes de cada commit, vale rodar um scanner como o [gitleaks](https://github.com/gitleaks/gitleaks):

```bash
gitleaks detect --source . -v
```

Se um segredo for commitado por engano, considere-o vazado: revogue o token no FortiGate (`execute api-user generate-key` gera um novo), o webhook no Slack ou a chave no MISP (*Auth keys*), e só depois limpe o histórico.

## Reportar um problema

Abra uma issue sem incluir dados sensíveis, ou use o recurso de *private vulnerability reporting* do GitHub neste repositório.
