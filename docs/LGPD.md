# Tratamento de dados pessoais

Uma solução de monitoramento de segurança trata dados pessoais o tempo todo, mesmo sem querer. Este documento lista onde eles aparecem neste projeto e o que foi feito para reduzir a exposição. Não é parecer jurídico; serve como ponto de partida para o encarregado (DPO) da organização que for usar o projeto.

## Onde há dado pessoal

| Dado | Onde aparece | Observação |
|---|---|---|
| Endereço IP de origem | logs do FortiGate, Apache, alertas do Wazuh, Slack, objetos no FortiGate | IP pode identificar uma pessoa, então é tratado como dado pessoal |
| URL e parâmetros da requisição | logs do WAF e do Apache, alertas | pode conter login, senha, token, CPF, e-mail |
| Conteúdo HTTPS decifrado | memória do FortiGate durante a inspeção | não é armazenado pelo projeto, mas os logs do WAF guardam trechos |
| Diff de arquivos do servidor | FIM com `report_changes` | pode copiar senhas e dados de arquivos de configuração |

## Medidas adotadas

- **Log cifrado em trânsito.** O syslog do FortiGate, que carrega URLs e parâmetros das requisições, vai com TLS até o rsyslog no manager. O arquivo bruto fica 7 dias (rotação diária) e o acesso é restrito ao root, ao usuário do rsyslog e ao grupo `adm`.
- **Mascaramento antes de sair do ambiente.** O Slack é um serviço externo, com dados armazenados fora do Brasil. Todo texto enviado passa pelo filtro do `custom-slack` (senhas, tokens, JWT, CPF, CNPJ, e-mail) e é truncado. O IP de origem é mantido porque é necessário para a resposta ao incidente.
- **Descrições de regra sem URL.** As regras não interpolam `$(url)` na descrição, para que a URL completa não vá parar em campos que outras integrações possam repassar sem filtro.
- **FIM sem diff de arquivos sensíveis.** `nodiff` para `.env`, `config.php`, `wp-config.php`, `.ini`, `.yml`, `.json`. A alteração ainda é detectada, só o conteúdo não é copiado.
- **Bloqueio temporário.** O IP fica no FortiGate por 5 minutos e é removido automaticamente. Reincidentes ficam até 24 horas.
- **Histórico mínimo de reincidência.** O arquivo de ocorrências guarda só IP e horários das últimas 24 horas; registros mais antigos são apagados a cada gravação. O diretório tem permissão restrita ao root.
- **Menor privilégio.** O usuário de API do FortiGate só altera objetos de endereço e só aceita conexão vinda do manager.
- **Segredos fora do repositório.** Token da API, URL do webhook e chaves do AbuseIPDB e do MISP ficam em arquivos locais com permissão restrita, listados no `.gitignore`.
- **Heartbeat externo.** O aviso enviado ao Healthchecks.io contém só o estado de serviços, processos e disco do manager; nenhum dado pessoal.
- **Consulta de reputação (AbuseIPDB).** O IP público de origem de um alerta é enviado ao AbuseIPDB, serviço sediado fora do Brasil, para obter a reputação. Isso é transferência internacional (art. 33) de um dado pessoal, limitada ao necessário: só o IP, só de alertas acima do nível de notificação, nunca de IPs internos, e no máximo uma vez a cada 24 h por IP. Sem o arquivo de chave, nada é enviado.
- **MISP.** A instância fica na rede de gestão, sem exposição externa. O Wazuh lê dela apenas IPs e grava avistamentos só em indicadores que já existem; nenhum IP novo é publicado automaticamente. O avistamento guarda o IP (que já estava no indicador), o horário e a regra que disparou. Se a instância compartilhar eventos com outras organizações, isso é compartilhamento de dado pessoal e precisa estar previsto no acordo da comunidade.
- **Backup.** Os backups contêm o banco do MISP e os estados da quarentena (IPs de terceiros) e ficam cifrados. Retenção de 7 dias nas VMs e 30 dias na máquina dos backups; material decifrado para teste ou restauração é apagado logo em seguida.
- **Zabbix.** Guarda só métricas numéricas (contagens, taxas, uso de recursos). Os alarmes enviados ao Slack levam nome do host, nome do alarme e valor; nenhum IP de origem ou dado de requisição.
- **Listas públicas de ameaças.** O `--update-cti` baixa listas públicas de redes e IPs maliciosos. Um IP desses pode ser o de uma pessoa com o equipamento comprometido; a lista serve só para decidir bloqueios temporários, é substituída a cada atualização e mantém a referência da fonte em cada entrada.
- **Dados de exemplo fictícios.** IPs de laboratório (RFC 1918) e de documentação (RFC 5737); nenhum dado real de pessoa ou organização.

## Retenção

O Wazuh não apaga nada por padrão. Os prazos abaixo estão aplicados no laboratório e ficam em arquivos de configuração do repositório; ajuste conforme a política da organização.

| Dado | Onde fica | Prazo | Mecanismo |
|---|---|---|---|
| Alertas para consulta | Wazuh Indexer (`wazuh-alerts-*`) | 90 dias | política ISM `wazuh-retencao` |
| Eventos brutos, monitoramento e estatísticas | Wazuh Indexer (`wazuh-archives-*`, `wazuh-monitoring-*`, `wazuh-statistics-*`) | 30 dias | política ISM `wazuh-curto` |
| Alertas em arquivo | manager, `/var/ossec/logs/alerts` | 30 dias | `soc-retencao.sh` (cron diário) |
| Eventos brutos em arquivo (se `logall` for ligado) | manager, `/var/ossec/logs/archives` | 30 dias | `soc-retencao.sh` |
| Log do próprio Wazuh | manager, `/var/ossec/logs/ossec` | 90 dias | `soc-retencao.sh` |
| Bloqueios e envios ao Slack | manager, `active-responses.log` e `integrations.log` | cerca de 90 dias (13 semanas) | `logrotate` |
| Syslog bruto do FortiGate | manager, `/var/log/fortigate` | 7 dias | `logrotate` |
| Histórico de reincidência | manager, `offenses.json` | 24 horas | o próprio script, a cada gravação |
| Cache de reputação (AbuseIPDB) | manager | 24 horas | a própria integração |
| Lista CTI | manager | substituída a cada dia | `--update-cti` |
| Indicadores e avistamentos | MISP | enquanto o indicador existir; feeds de lista com *delta merge* removem o que sai da origem | configuração dos feeds no MISP |

Os prazos do manager têm mínimo de 7 dias no script: um valor menor ou inválido no arquivo de configuração não apaga nada e gera alerta. A política ISM vale para índices novos e foi aplicada também aos existentes na instalação.

Fica de fora, por depender de cada ambiente: os logs locais do FortiGate (ajustáveis em `config log disk setting`) e o histórico do canal do Slack (configuração de retenção do workspace).

## Pontos para quem for implantar

- **Base legal.** O tratamento para segurança da informação costuma se apoiar em legítimo interesse (art. 7º, IX) e no dever de segurança do art. 46 da LGPD. Registre isso no inventário de dados (ROPA) da organização.
- **Retenção.** Os prazos da seção anterior são um ponto de partida de laboratório. Alinhe com o encarregado e com exigências do setor (PCI DSS, por exemplo, pede um ano de logs de auditoria).
- **Acesso ao canal do Slack.** Restrinja aos analistas de segurança e configure retenção de mensagens no workspace.
- **Transferência internacional.** O envio para o Slack é transferência internacional (art. 33). Confira se o contrato com o fornecedor cobre isso.
- **Logs do WAF no FortiGate.** O mascaramento deste projeto vale só para o Slack. Os logs brutos no FortiGate e no Wazuh continuam com a URL completa; proteja o acesso a eles.
