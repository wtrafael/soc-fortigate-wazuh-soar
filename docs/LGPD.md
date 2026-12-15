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
- **Segredos fora do repositório.** Token da API e URL do webhook ficam em arquivos locais com permissão restrita, listados no `.gitignore`.
- **Consulta de reputação (AbuseIPDB).** O IP público de origem de um alerta é enviado ao AbuseIPDB, serviço sediado fora do Brasil, para obter a reputação. Isso é transferência internacional (art. 33) de um dado pessoal, limitada ao necessário: só o IP, só de alertas acima do nível de notificação, nunca de IPs internos, e no máximo uma vez a cada 24 h por IP. Sem o arquivo de chave, nada é enviado.
- **Listas públicas de ameaças.** O `--update-cti` baixa listas públicas de redes e IPs maliciosos. Um IP desses pode ser o de uma pessoa com o equipamento comprometido; a lista serve só para decidir bloqueios temporários, é substituída a cada atualização e mantém a referência da fonte em cada entrada.
- **Dados de exemplo fictícios.** IPs de laboratório (RFC 1918) e de documentação (RFC 5737); nenhum dado real de pessoa ou organização.

## Pontos para quem for implantar

- **Base legal.** O tratamento para segurança da informação costuma se apoiar em legítimo interesse (art. 7º, IX) e no dever de segurança do art. 46 da LGPD. Registre isso no inventário de dados (ROPA) da organização.
- **Retenção.** Defina por quanto tempo ficam `alerts.json`, `archives.json`, `active-responses.log` e os logs do FortiGate. O Wazuh não apaga nada por padrão; use política de ILM no indexer e rotação no manager.
- **Acesso ao canal do Slack.** Restrinja aos analistas de segurança e configure retenção de mensagens no workspace.
- **Transferência internacional.** O envio para o Slack é transferência internacional (art. 33). Confira se o contrato com o fornecedor cobre isso.
- **Logs do WAF no FortiGate.** O mascaramento deste projeto vale só para o Slack. Os logs brutos no FortiGate e no Wazuh continuam com a URL completa; proteja o acesso a eles.
