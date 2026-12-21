# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/); versões seguem [SemVer](https://semver.org/lang/pt-BR/).

## [Não lançado]

### Adicionado

- Painel do Wazuh Dashboard (objetos salvos em NDJSON): ataques, quarentenas, origens, técnicas ATT&CK, assinaturas do WAF e eventos da automação.
- Mapa de cobertura MITRE ATT&CK (camada do Navigator e documento), com lacunas priorizadas e teste no CI que exige que toda técnica das regras esteja no mapa.
- Teste de regressão semanal das detecções: o Kali roda os cenários (timer systemd) e o manager confere detecção, quarentena e remoção de cada um, com alerta no Slack e alarme no Zabbix.

- Backup da configuração do FortiGate pela API, com usuário próprio, dentro do backup cifrado do manager.
- Tarefa agendada no Windows para puxar e verificar os backups, com log próprio.

### Segurança

- Corrigida a evasão da quarentena por `user=` na URL ou no User-Agent: patch no decoder padrão do FortiGate do Wazuh, com campos ancorados e `user` como campo dinâmico.
- SSH das VMs só por chave; chave de backup restrita a sftp somente leitura a partir de um IP.

## [1.2.0] - 2026-12-17

### Adicionado

- Backup diário cifrado com `openssl cms` (manager, MISP e Zabbix), puxado para uma máquina externa, monitorado pelo Zabbix e com restauração do MISP testada.

### Segurança

- PSK entre os agentes e o servidor do Zabbix; conexões sem criptografia recusadas.
- URL do webhook do Slack guardada no tipo de mídia do Zabbix, fora do *Action log*.

## [1.1.0] - 2026-12-17

### Adicionado

- Métricas e tendência com Zabbix 8.0 LTS (Docker), na VM do MISP: exportador das métricas do Wazuh sem dar ao agente acesso aos segredos, template com 15 itens e alarmes (descartes, filas, analysisd parado, agentes, lista CTI) e alertas no Slack por webhook de entrada.
- Runbook com os alarmes do Zabbix.

### Corrigido

- Documentação dos incidentes de disco nas duas VMs e do `needrestart` reiniciando serviços durante instalações.

## [1.0.0] - 2026-12-17

Primeira versão estável, validada no laboratório com FortiOS 8.0.2 (VM), Wazuh 4.11.2 e MISP 3.0.

### Detecção

- Inspeção SSL de entrada no FortiGate com o certificado do servidor e perfil de WAF dedicado.
- Regras de WAF penduradas nas regras padrão do FortiGate (`if_group`), separando bloqueio de requisição (ataque) de bloqueio de resposta (configuração do servidor).
- Detecção de SQLi, XSS, injeção de comando e scanner, com correlação de rajada por grupo (`if_matched_group`).
- Detecção no servidor web: RCE na URL do `access.log`, força bruta por respostas 401/403 e arquivo executável novo no site (FIM).
- Mapeamento MITRE ATT&CK nas regras.

### Resposta

- Quarentena automática do IP de origem no FortiGate pela API REST, com usuário de API restrito, TLS verificado e allowlist.
- Bloqueio temporário e progressivo: 5 min, 1 h e 24 h para reincidentes, com alerta de reincidência.
- Limpeza de bloqueios vencidos pelo cron, cobrindo reinícios do manager.

### Inteligência de ameaças

- Lista CTI gerada diariamente a partir de Spamhaus DROP, abuse.ch Feodo Tracker e Emerging Threats, com expansão para prefixos aceitos pelo CDB, filtros e validação antes de aplicar.
- Integração com MISP: IPs do MISP na lista CTI e avistamento registrado a cada quarentena de um IP já conhecido.
- Reputação do AbuseIPDB nos alertas do Slack, com cache.

### Monitoramento da própria solução

- Healthcheck da API do FortiGate, do destino e do TLS do syslog e da chave do MISP, com alerta em caso de falha.
- Heartbeat externo pelo Healthchecks.io (serviços, processos do Wazuh e disco).
- Syslog do FortiGate com TLS por meio do rsyslog, restrito às origens conhecidas.

### Dados pessoais e segurança

- Mascaramento de senhas, tokens, JWT, CPF, CNPJ e e-mail antes de enviar ao Slack.
- Política de retenção: ISM no indexer (90 e 30 dias), limpeza diária no manager com prazo mínimo e rotação dos logs da automação.
- Documentação de LGPD, segredos fora do repositório e varredura de segredos no CI.

### Documentação e testes

- Arquitetura, decisões, resultados da validação e registro dos problemas encontrados.
- Runbook de operação com o diagnóstico de cada alerta.
- Testes unitários dos scripts, validação dos XML e roteiro de cenários de ataque a partir do Kali.

[1.2.0]: https://github.com/wtrafael/soc-fortigate-wazuh-soar/releases/tag/v1.2.0
[1.1.0]: https://github.com/wtrafael/soc-fortigate-wazuh-soar/releases/tag/v1.1.0
[1.0.0]: https://github.com/wtrafael/soc-fortigate-wazuh-soar/releases/tag/v1.0.0
