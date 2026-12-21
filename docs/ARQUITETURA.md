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

Visto do cliente, antes e depois da mudança:

```
antes:  subject=CN=zhost  issuer=... CN=Fortinet Untrusted CA
depois: subject=CN=zhost  issuer=CN=zhost
```

Nos dois casos o WAF inspeciona o conteúdo (a página normal responde 200 e o ataque, 403); a diferença é que agora o cliente recebe o certificado do próprio servidor.

### Quarentena por grupo de endereços

Em vez de criar uma política por IP, existe uma única política de `deny` com origem no grupo `Wazuh-Quarantine`, acima da política WAN → DMZ. O script só mexe em objetos de endereço e na lista de membros do grupo. Isso permite que o usuário de API tenha permissão apenas em `address`, sem acesso a políticas.

### Bloqueio temporário e progressivo

Bloqueio permanente automático gera mais problema do que resolve: IPs dinâmicos, NAT de operadora e falsos positivos acabam bloqueando gente legítima. Com timeout, o Wazuh chama o mesmo script com `delete` e o IP sai sozinho.

Um tempo fixo, porém, trata igual quem errou uma vez e quem volta a atacar a cada 5 minutos. Por isso a duração cresce com a reincidência dentro de 24 horas: 5 min, 1 h, 24 h. O `<timeout>` do Wazuh continua fixo em 300 s (ele não varia por evento); quando o `delete` chega antes da validade gravada no objeto, o script mantém o bloqueio e o `--cleanup` remove depois. O histórico de ocorrências fica num arquivo local com trava (`flock`), porque dois alertas podem chegar ao mesmo tempo.

O timeout fica só na memória do `wazuh-execd`. Se o manager reinicia no meio de uma quarentena, o `delete` nunca acontece. Por isso o script grava a validade no comentário do objeto (`expira=<epoch>`) e um cron roda `--cleanup` a cada 5 minutos para remover o que venceu.

### API pela rede de gestão

O manager tem uma segunda interface na rede de gestão e é por ela que chama a API do FortiGate. A interface da DMZ só aceita ping. O usuário de API tem perfil restrito a objetos de endereço e `trusthost` com o IP do manager nessa rede; mesmo que o token vaze, ele não altera políticas nem administra o equipamento.

### Monitoramento da própria integração

Nos testes, a quarentena parou duas vezes sem nenhum aviso: uma com a API do FortiGate inacessível, outra com o syslog apontando para um IP antigo. Nos dois casos o WAF continuou bloqueando requisição por requisição, então tudo parecia funcionar.

Duas peças cobrem isso:

- o script grava `erro:` no `active-responses.log` sempre que uma chamada falha. Um decoder próprio e a regra 100581 transformam essas linhas em alerta no Slack, com `ignore="1800"` para não repetir mais de uma vez a cada 30 minutos enquanto a falha durar;
- o `--healthcheck`, a cada 5 minutos pelo cron, testa a API mesmo sem nenhum ataque acontecendo e compara o destino do syslog configurado no FortiGate com o esperado (`SYSLOG_SERVER`). Para isso o usuário de API ganhou só leitura da configuração de log.

Isso não cobre o manager inteiro fora do ar: se ele cai, nada nele avisa. Para esse caso há um heartbeat externo, no modelo de "dead man's switch": a cada 5 minutos o manager confere serviços, processos do Wazuh e disco, e avisa o Healthchecks.io, com sucesso ou com a lista do que falhou. Se os avisos param, quem alerta é o serviço externo. A tolerância de 10 minutos cobre os reinícios planejados, como o da atualização diária da lista CTI.

O aviso leva só o estado dos serviços; nenhum IP ou conteúdo de alerta sai do servidor. A URL de ping fica num arquivo legível só pelo root, porque quem a tiver consegue mandar "está tudo bem" em nome do manager.

### Syslog com TLS por meio do rsyslog

O FortiGate manda o log com o conteúdo das requisições (URLs, parâmetros) e, em UDP, isso passa em texto claro pela rede. O Wazuh não aceita syslog com TLS, então o rsyslog fica no meio: recebe com TLS na porta 6514, grava a mensagem sem o cabeçalho de prioridade (`%rawmsg-after-pri%`, o formato que o decoder `fortigate-firewall-v5` espera) num arquivo, e o Wazuh lê esse arquivo.

O FortiGate valida o certificado do rsyslog contra uma CA importada; o rsyslog não exige certificado do FortiGate, mas só aceita conexões dele e do próprio manager. O `--healthcheck` com `SYSLOG_TLS=true` alerta se alguém voltar o FortiGate para UDP.

### Reputação do IP no alerta

Um alerta de SQLi vindo de um IP com centenas de denúncias no AbuseIPDB provavelmente é um scanner automatizado; o mesmo alerta vindo de um IP sem histórico merece mais atenção. Por isso a integração com o Slack consulta o AbuseIPDB e acrescenta a reputação ao alerta.

Três cuidados: só IPs públicos são consultados (IP interno não sai do ambiente); há cache de 24 h, porque o plano gratuito limita as consultas diárias e o mesmo atacante costuma gerar vários alertas; e qualquer falha (timeout, cota esgotada) resulta num alerta sem o campo, nunca num alerta perdido. A chave fica num arquivo próprio em vez do `<api_key>` do `ossec.conf`, porque o Wazuh repassa o `<api_key>` como argumento de linha de comando.

### Retenção com prazo mínimo

O Wazuh guarda alertas e logs indefinidamente. A retenção ficou dividida por onde o dado mora: os alertas de consulta no indexer, com política de ciclo de vida (ISM), e os arquivos locais do manager com um script diário e `logrotate`. Os alertas em arquivo ficam menos tempo no manager (30 dias) que no indexer (90), porque a consulta acontece no indexer; o arquivo local só serve para reprocessamento.

O script recusa prazo abaixo de 7 dias ou valor inválido e, nesses casos, não apaga nada e gera alerta. Um erro de digitação no arquivo de configuração não pode apagar o histórico de um incidente em andamento.

### MISP como fonte e destino de indicadores

As listas públicas da CTI são boas, mas fixas: o que entra nelas não depende de quem usa. Um MISP próprio deixa a equipe somar listas, eventos de comunidades e indicadores criados à mão, e o Wazuh consome tudo pela mesma consulta. No caminho inverso, o avistamento registra no MISP que aquele indicador foi visto atacando este ambiente, informação que ajuda a decidir o que priorizar e que pode ser compartilhada com outras organizações.

Algumas escolhas:

- **Leitura pela API, não pela exportação pronta.** O MISP gera listas de bloqueio prontas, mas a consulta pela API permite aplicar os mesmos filtros das outras fontes (IP privado, IPv6, allowlist) e a mesma janela de tempo, e falha de forma explícita.
- **Janela de 30 dias pelo `timestamp` do atributo,** não pela data de publicação do evento: os eventos criados por feed de lista não são publicados, e o filtro por publicação devolvia zero.
- **Avistamento só para IP que já está no MISP.** Criar um evento novo a cada quarentena publicaria IPs de terceiros a partir de detecções automáticas, muitas vezes de vida curta; isso fica para uma decisão manual do analista.
- **O MISP nunca bloqueia a quarentena.** O bloqueio no FortiGate acontece antes da chamada ao MISP, e o avistamento tem timeout curto.
- **Menor privilégio.** Usuário `User` numa organização própria, chave restrita ao IP do manager e com expiração.

### Métricas com Zabbix, sem abrir os segredos

O heartbeat responde "está de pé?"; faltava "está piorando?". O disco do manager chegou a 99% sem que nada mostrasse a subida nos dias anteriores. O Zabbix guarda a série e alarma antes do limite.

- **Zabbix e não Prometheus:** um servidor só com interface, alarmes e histórico, numa VM já existente; o Prometheus pediria exporters, Grafana e Alertmanager.
- **Arquivo intermediário em vez de grupo `wazuh`:** o agente do Zabbix lê um JSON só com números, gerado por um script root. Dar ao usuário `zabbix` o grupo `wazuh` seria simples, mas abriria o token do FortiGate e as chaves do MISP e do AbuseIPDB a mais um processo.
- **Agentes ativos com PSK:** nenhuma porta nova nos hosts monitorados, e o servidor só aceita métricas de quem tem a chave do host.
- **Webhook de entrada no Slack:** o mesmo mecanismo do Wazuh, sem token de bot, com a URL fora do repositório, guardada no tipo de mídia (visível só para Super admin) e validada pelo script.

### Backup cifrado para uma chave que não está nas VMs

O backup carrega todos os segredos do projeto: token do FortiGate, chaves do MISP e do AbuseIPDB, PSK do Zabbix e senhas de banco. Cifrar com senha exigiria guardar a senha na VM para o cron usar, e quem invadisse a VM teria as duas coisas. Com `openssl cms` e um certificado, cada VM só consegue cifrar; a chave privada fica no cofre e na máquina que guarda os backups.

- **Dumps quentes.** `mysqldump --single-transaction` e `pg_dump` não param o MISP nem o Zabbix; o script confere o cabeçalho de cada dump antes de cifrar, para não guardar um arquivo vazio com cara de backup.
- **Puxar em vez de empurrar.** A máquina dos backups busca os arquivos; as VMs não guardam credencial de nenhum destino.
- **Alertas indexados fora.** O histórico do indexer tem retenção própria e, no laboratório, pode ser perdido numa reconstrução; em produção, entram snapshots do OpenSearch.

### Acesso às VMs só por chave, e uma chave que só lê

O login por senha no SSH foi desligado nas VMs (`PasswordAuthentication no`, num arquivo `00-` para vencer o `50-cloud-init.conf` do Ubuntu). A chave de administração tem frase-senha e fica no agente do SSH do Windows. A tarefa que puxa os backups usa outra chave, sem frase-senha, mas limitada no servidor: só a partir do IP da máquina dos backups, sem shell (`restrict`) e presa a um `sftp-server -R`, que lê e não escreve. Roubar essa chave dá acesso de leitura ao que o usuário já lê, e nada além.

### Teste de regressão orientado a evento

Detecção que funcionou uma vez pode parar sem aviso depois de uma atualização. Os cenários de ataque viraram um teste semanal, com conferência automática. O Kali não alcança o manager, e as VMs nem sempre estão ligadas; em vez de um horário combinado, o manager procura alertas dos IPs de teste e confere cada rodada uma vez, 15 minutos depois do primeiro alerta. O resultado vai para o mesmo log da automação (falha vira 100581) e para o Zabbix (8 dias sem sucesso vira alarme). Na primeira rodada, o teste já achou uma evasão real (próxima seção).

### Decoder do FortiGate endurecido

O decoder padrão do Wazuh procura cada campo do FortiGate em qualquer ponto da linha. Dentro do valor da URL ou do User-Agent, `user=...` vira o usuário do evento, e caracteres especiais fazem o analysisd recusar o active response por segurança. Dois caminhos foram avaliados: filtrar a URL antes do Wazuh, ou corrigir o decoder. Corrigir o decoder trata a causa e protege também outros campos. Como o arquivo do Wazuh é GPL e este repositório é MIT, o repositório leva um script que aplica a mudança no manager, e não o arquivo alterado.

### Allowlist e validação do IP

Antes de chamar a API, o script:

- valida que `srcip` é um IPv4 de verdade (o valor vem de log, então não pode ir direto para a URL da API);
- ignora loopback, link-local, multicast e `0.0.0.0`;
- ignora qualquer rede da `ALLOWLIST` (gateway, manager, gestão).

Sem isso, um log forjado ou uma regra mal ajustada poderia colocar o próprio Wazuh Manager em quarentena.

### Configuração em arquivo, não em variável de ambiente

O `wazuh-execd` não repassa variáveis de ambiente customizadas para os scripts de active response. O token e a URL ficam em `/var/ossec/etc/fortigate-quarantine.conf`, com dono `root:wazuh` e permissão `640`.

### Verificação TLS ligada por padrão

A chamada à API do FortiGate valida o certificado (`VERIFY_TLS=true`, com `CA_FILE`). O certificado de fábrica do FortiGate não serve para isso porque não tem o IP de gestão no SAN; a interface de gestão usa um certificado próprio (`admin-server-cert`), e o manager confia nele pelo `CA_FILE`. Sem isso, quem estivesse no caminho entre manager e FortiGate poderia capturar o token da API.

### Lista CTI em CDB

A lista em `etc/lists/cti-malicious-ips` é compilada pelo Wazuh na inicialização e consultada com `address_match_key`. Esse tipo de consulta só entende prefixos em fronteira de octeto (`10.` = /8, `10.1.` = /16, `10.1.2.` = /24, IP completo = /32), não CIDR arbitrário. Por isso o `--update-cti` expande cada rede para a fronteira menor seguinte: uma /20 vira 16 entradas /24. Arredondar para /16 seria mais simples, mas bloquearia endereços que nenhuma fonte apontou.

A lista é gerada a partir de três fontes públicas (Spamhaus DROP, abuse.ch Feodo Tracker e Emerging Threats), opcionalmente de uma instância MISP, mais um arquivo de entradas manuais (`cti-local`). No repositório só vai o arquivo manual, com um IP do laboratório e endereços de documentação (RFC 5737), para não publicar IPs reais de terceiros como maliciosos.

Como o Wazuh só recarrega o CDB ao iniciar, o script reinicia o manager quando a lista muda, depois de validar com `wazuh-analysisd -t`. A atualização roda uma vez por dia, de madrugada.

## Validação

Executada em 15/12/2026 com `tests/run-scenarios.sh`, a partir do Kali, cada cenário saindo de um IP diferente.

| Cenário | Origem | Regra | Resultado |
|---|---|---|---|
| IP listado na CTI | .250 | 100550, 100551 | primeira requisição passa (200), IP em quarentena em seguida |
| SQLi | .101 | 100515 | 403 no WAF, IP em quarentena |
| Injeção de comando | .102 | 100517 | 403 no WAF, IP em quarentena |
| Rajada de SQLi/XSS | .103 | 100515 | 4 respostas 403 e a 5ª já sem resposta: quarentena em ~2s |
| Força bruta em `/restrito/` | .104 | 100569 → 100570 | 6 respostas 401, IP em quarentena |
| `?cmd=id` (não reconhecido pelo WAF) | .105 | 100561 | passou pelo WAF, detectado no access.log, IP em quarentena |
| Quarentena ativa | .102 | - | conexão sem resposta (000) |
| Web shell | zhost | 100560 | alerta no Slack em menos de 5s |
| Mascaramento | .101 | 100515 | Slack mostrou `password=[REDACTED]&token=[REDACTED]&cpf=[REDACTED]` |
| Remoção automática | todos | - | `delete` dos 6 IPs após 300s; acesso voltou (200) |
| Scanner (User-Agent do `curl`) | .106 | 100516 → 100520 | 5 respostas 403, correlação no 5º evento, IP em quarentena |
| Bloqueio progressivo | .98 (manual) | - | 1ª ocorrência removida no `delete`; 2ª mantida por 1 h; 3ª renovada para 24 h com alerta 100582 |
| Syslog com TLS | envio simulado (TLS 1.2) | 100515 | linha gravada pelo rsyslog sem o cabeçalho; alerta com `location` = `/var/log/fortigate/fortigate.log`; IP em quarentena. Envio pelo próprio FortiGate não testado (licença de avaliação) |
| Retenção | manager e indexer | 100581 | script sem nada a remover dentro do prazo; prazo inválido recusado com alerta; políticas ISM aplicadas a 6 índices de alertas e 6 de monitoramento/estatísticas sem falhas |
| Heartbeat externo | manager | 100581 | aviso de sucesso a cada 5 min; com o rsyslog parado, aviso de falha (`serviço rsyslog: inactive`), check em "down" e notificação no Slack; de volta a "up" ao religar |
| Feed de CTI | IP real da Emerging Threats | 100550 | lista gerada com 14.992 entradas; log de tráfego com esse IP classificado como 100550 no `wazuh-logtest` |
| MISP como fonte da CTI | MISP 3.0 com Feodo Tracker e blocklist.de | 100550 | 25.458 IPv4 públicos lidos em 3 páginas; lista com 39.414 entradas (24.420 do MISP após filtros e deduplicação) |
| Avistamento no MISP | .124 (indicador de teste) e .125 | 100583 | `.124` em quarentena e avistamento registrado no indicador, com alerta 100583; `.125`, fora do MISP, em quarentena e só uma linha de log |
| MISP recusando escrita | chave *read only* | 100581 | quarentena feita normalmente; falha do avistamento registrada como erro |
| Métricas no Zabbix | manager e VM do MISP | - | 15 itens do Wazuh coletando (eventos por segundo, filas, descartes, sessões de agentes, falhas da automação, lista CTI) além do template do Linux |
| PSK nos agentes do Zabbix | manager e VM do MISP | - | coluna *Agent encryption* com PSK nos dois hosts, coleta sem interrupção na troca e conexão sem criptografia desabilitada |
| Alarme do Zabbix no Slack | agente da VM do MISP parado | - | "Active checks are not available" (alta) cerca de 7 min depois do `stop`, entregue no canal do Slack |
| Backup das VMs | manager e VM do MISP | - | arquivos cifrados de 1 MB (manager, 173 itens) e 150 MB (MISP e Zabbix, 43 itens), puxados para o Windows e decifrados com a chave privada |
| Teste de regressão (1ª rodada) | cenários pelo timer do Kali | todas | 8/8 detecções e 6/7 quarentenas: o SQLi (`.101`) detectado, mas sem quarentena (evasão pelo decoder, corrigida) |
| Teste de regressão após o patch do decoder | rodada completa | todas | `ok`: 8/8 detecções, 7/7 quarentenas e remoções no prazo |
| Conferência com VM suspensa | rodada durante suspensão do host | - | remoção fora do prazo apontada; com salto de relógio na janela, o resultado passa a ser marcado como inconclusivo |
| SSH só por chave | manager e VM do MISP | - | login com senha recusado (`Permission denied (publickey)`); chave de administração funcionando |
| Chave de backup restrita | `from=`, `restrict`, `sftp-server -R` | - | sem shell (nada impresso para `hostname`), `mkdir` recusado, download dos backups funcionando |
| Backup do FortiGate | API REST com usuário próprio | - | `fortigate.conf` (cifrado pelo FortiGate) no backup do manager, papel `manager fortigate` |
| Backup puxado pelo Agendador | tarefa diária no Windows | - | execução registrada no log pela tarefa, com os dois hosts verificados |
| Restauração de arquivo do manager | `local_rules.xml` decifrado no Windows | - | SHA-256 igual ao do arquivo em produção no manager |
| Restauração do banco do MISP | dump importado num MariaDB temporário | - | 1.197 eventos e 281.373 atributos, iguais à instância real; importação em 1 min 30 s |
| Disco do manager cheio (incidente real) | manager | 100581, 203 | heartbeat apontou `/` e `/var` em 99% e o Healthchecks.io avisou no Slack; causa encontrada e disco de volta a 30% |

### Capturas

As capturas foram tiradas no laboratório. Nome do equipamento, usuário administrativo, UUIDs e IPs públicos de terceiros estão desfocados.

Bloqueio do WAF visto no FortiGate: assinatura "Generic Attacks" na requisição, perfil `waf-zhost`.

![Log de WAF no FortiGate](img/fortigate-waf-log.png)

IP colocado em quarentena pelo script: o objeto `Wazuh-Block-<ip>` dentro do grupo usado pela política de bloqueio, ao lado do placeholder.

![Grupo Wazuh-Quarantine com o IP bloqueado](img/fortigate-quarantine-grupo.png)

Bloqueio progressivo: terceira ocorrência do mesmo IP em 24 h, bloqueio renovado para 24 h e alerta 100582.

![Alerta de IP reincidente no Slack](img/slack-100582-reincidente.png)

Reputação no AbuseIPDB acrescentada ao alerta (IP de origem desfocado por ser de terceiro).

![Alerta com reputação do AbuseIPDB](img/slack-100515-abuseipdb.png)

Heartbeat externo: o Healthchecks.io avisa quando o manager volta a mandar sinal, com o diagnóstico enviado pelo script.

![Notificação do Healthchecks.io no Slack](img/healthchecks-heartbeat.png)

Avistamentos no MISP, num evento de teste com IPs do laboratório. As linhas com origem `wazuh-fortigate regra 100515` foram gravadas pelo script ao colocar o IP em quarentena; a do meio foi um teste manual da API.

![Avistamentos registrados no MISP](img/misp-avistamento.png)

### Log da execução

Trecho do `active-responses.log` da execução (horário UTC):

```
13:50:19 add 192.168.10.250: adicionado ao grupo Wazuh-Quarantine
13:50:20 add 192.168.10.102: adicionado ao grupo Wazuh-Quarantine
13:50:20 add 192.168.10.101: adicionado ao grupo Wazuh-Quarantine
13:50:21 add 192.168.10.103: adicionado ao grupo Wazuh-Quarantine
13:50:21 regra 100550: 192.168.10.250 já tem bloqueio ativo, execd abortou
13:50:21 regra 100515: 192.168.10.103 já tem bloqueio ativo, execd abortou
13:50:21 regra 100551: 192.168.10.250 já tem bloqueio ativo, execd abortou
13:50:31 add 192.168.10.104: adicionado ao grupo Wazuh-Quarantine
13:50:31 add 192.168.10.105: adicionado ao grupo Wazuh-Quarantine
13:55:20 delete 192.168.10.102: removido da quarentena (timeout expirado)
13:55:22 delete 192.168.10.101: removido da quarentena (timeout expirado)
13:55:23 delete 192.168.10.250: removido da quarentena (timeout expirado)
13:55:24 delete 192.168.10.103: removido da quarentena (timeout expirado)
13:55:31 delete 192.168.10.104: removido da quarentena (timeout expirado)
13:55:33 delete 192.168.10.105: removido da quarentena (timeout expirado)
```

As linhas `execd abortou` são o handshake `check_keys` funcionando: vários alertas chegaram para o mesmo IP e só o primeiro chamou a API.

Para acompanhar durante o teste:

```bash
sudo tail -f /var/ossec/logs/active-responses.log
sudo tail -f /var/ossec/logs/alerts/alerts.json | jq -c 'select(.rule.id|startswith("1005")) | {id:.rule.id, lvl:.rule.level, src:.data.srcip}'
```

E no FortiGate: `show firewall addrgrp Wazuh-Quarantine`.

## Problemas encontrados

Registro do que não funcionou de primeira e como foi resolvido.

**Regras de WAF nunca disparavam.** O `wazuh-logtest` mostrou o log decodificado corretamente (`fortigate-firewall-v5`, com `subtype=waf`), mas classificado pela regra padrão 81620 ("URL Blocked by Firewall", nível 3). A 100510 usava `decoded_as` e era uma regra raiz; como a árvore da regra padrão casava antes, ela nunca era avaliada. Solução: `if_group fortigate`, pendurando a regra abaixo das padrão.

**Grupos com nome parecido.** O `if_group` compara por trecho do nome. Um grupo chamado `web_attack` numa regra de WAF faria as regras de Apache (`if_group web`) virarem filhas dela. Os grupos das regras locais foram renomeados para não conter `web` nem `fortigate`.

**O WAF bloqueava o site inteiro.** Duas causas, vistas nos detalhes do log do FortiGate:
- o User-Agent do `curl` era bloqueado como "Bad Robot" (`direction=request`);
- com User-Agent de navegador, o Apache respondia 200, mas o WAF bloqueava a **resposta** por "Information Disclosure" (`direction=response`), por causa do cabeçalho `Server` com a versão do Apache.

A correção foi no servidor (`ServerTokens Prod`), não no WAF. E isso revelou um falso positivo nas regras: o bloqueio de resposta contava para a correlação, e um visitante comum podia ir para a quarentena. Agora a 100510 considera só `direction=request` e a resposta tem a regra 100512, que não bloqueia.

**Quarentena criada mas sem efeito.** A política de bloqueio tinha ID 2 e estava abaixo da política que libera o tráfego. O FortiGate avalia na ordem da lista; resolvido com `move 2 before 1`.

**Regra de frequência precisa de N+1 eventos.** A 100570 (`frequency="5"`) só disparou no 6º evento, e a 100520 (`frequency="4"`) no 5º. Na rajada de SQLi, a 100520 nem chegou a disparar porque o IP já estava em quarentena pela 100515 depois do primeiro evento. A correlação é útil sobretudo para eventos que não bloqueiam sozinhos, como scanner.

**Correlação que nunca disparava.** No teste de scanner chegaram 9 alertas 100516 do mesmo IP em 8 segundos, e a 100520 não disparou. Ela usava `if_matched_sid 100510`, mas nenhum evento termina na 100510: todos descem para uma regra filha (100515, 100516 ou 100517). Na força bruta isso não aparecia porque a 100569 não tem filhas. Solução: um grupo comum (`waf_req`) na 100510 e nas filhas, e a 100520 contando com `if_matched_group`.

**Syslog apontando para IP que mudou.** Depois de fixar o IP de gestão do manager, o FortiGate continuou bloqueando e registrando localmente, mas nenhum alerta chegava ao Wazuh: o syslog estava configurado para o IP antigo, que vinha do DHCP. O syslog passou a ir para o IP da DMZ (fixo), e o `<allowed-ips>` do manager foi restringido ao FortiGate. Antes estava em `192.168.0.0/16`, o que permitiria a qualquer máquina dessas redes injetar eventos e provocar quarentena de um IP qualquer.

**Bloqueios que nunca saíram.** O manager foi desligado com dois IPs em quarentena; ao ligar, eles continuavam bloqueados. Daí o `--cleanup` com validade gravada no objeto.

**Código HTTP 500 ambíguo.** O FortiOS devolve 500 tanto para "objeto já existe" (erro -5) quanto para "objeto não encontrado" (erro -3). A primeira versão do script tratava qualquer 500 como "já existe" e escondia erros reais. Agora o script consulta antes de criar e registra o código e a mensagem do FortiOS quando algo falha.

**Integração com o Slack filtrando por grupo.** O bloco `<integration>` estava com `<group>waf</group>`. Depois da mudança de nome dos grupos, nenhum alerta saía, e o FIM e o Apache nunca teriam saído. Trocado por `<level>9</level>`.

**IP de gestão trocado pelo DHCP.** A interface de gestão do FortiGate e a do manager estavam em DHCP. Depois de reiniciar as VMs, o FortiGate recebeu outro IP e a quarentena parou: o `active-responses.log` registrou `No route to host`, mas nenhum alerta saiu, e os ataques seguintes só seriam bloqueados pelo WAF, sem quarentena. Os dois agora têm IP fixo, fora da faixa distribuída pelo DHCP da rede (para evitar conflito), e o `trusthost` do usuário de API aponta para o IP fixo do manager.

**Inspeção SSL de entrada na VM de avaliação.** Três bloqueios seguidos ao configurar o perfil:
- a licença de avaliação limita o número de perfis SSL, e criar um novo falhou com `reached the maximum number of entries`. O perfil `custom-deep-inspection` foi convertido, já que não pode ser renomeado (`Can not rename a static table`);
- o modo `replace` não aceita as isenções por categoria que vêm no perfil padrão (`can't support category exempt`); foi preciso limpar o `ssl-exempt`;
- os certificados gerados com `openssl req -x509` padrão saem como `CA:TRUE`. O FortiGate importa, mas não lista para seleção no perfil (`entry not found in datasource`). Regenerados como certificado de servidor (`CA:FALSE`, `serverAuth`).

**CTI sem conseguir baixar as listas.** Com `curl` as três fontes respondiam 200, mas o script falhava com `CERTIFICATE_VERIFY_FAILED`. O script roda com o Python embutido do Wazuh, que não usa o repositório de certificados do sistema. O download passou a apontar explicitamente para `/etc/ssl/certs/ca-certificates.crt`, como a integração do Slack já fazia. Como nenhuma fonte respondeu, a lista anterior foi mantida e os erros viraram alerta: o comportamento de falha funcionou antes do caminho feliz.

**Syslog com TLS na VM de avaliação.** Quatro coisas no caminho:
- a licença de avaliação do FortiGate só permite criptografia fraca; a importação da CA foi recusada (`-155` na interface, `Input is not a valid CA certificate` no CLI). O lado do FortiGate ficou sem teste e o laboratório continua em UDP;
- o rsyslog, mesmo rodando como root na validação, não lia os certificados: o perfil AppArmor do Ubuntu não inclui `/etc/rsyslog-tls`. Resolvido com um ajuste em `/etc/apparmor.d/local/`;
- o Wazuh foi reiniciado antes de o rsyslog criar o arquivo, e o logcollector registrou `Could not open file`. O arquivo agora é criado na instalação;
- o `openssl s_client` em pipe encerrava a conexão antes de mandar a linha, de forma intermitente; o teste passou a usar um envio próprio em Python (`tests/send-tls-syslog.py`).

**API do indexer recusando `localhost`.** As chamadas para criar as políticas de retenção voltavam vazias: com `curl -s`, o erro de TLS ficava escondido. Com `-sS` apareceu `no alternative certificate subject name matches target hostname 'localhost'`: o certificado do indexer é emitido para o endereço do `network.host` (`127.0.0.1`). Os comandos passaram a usar esse endereço, sem desligar a verificação.

**MISP: nginx reiniciando em loop.** Depois do `docker compose up`, o `misp-nginx` ficava em `Restarting`. O log dizia que a chave TLS existia, mas não era legível pelo UID 101, usuário do nginx dentro do container. A chave tinha sido gerada com permissão só para o dono. Resolvido dando o grupo 101 à chave, com permissão 640, sem abrir leitura para outros.

**MISP: feeds habilitados e nenhum indicador.** Feodo e blocklist.de estavam com *Enabled* e *Caching* ligados, mas a API devolvia zero IPs. O *caching* só guarda o feed para mostrar correlações; quem cria os eventos é o *fetch*, que precisou ser rodado (e agendado no cron). Depois do fetch: 2 eventos, 7 e 25.990 atributos.

**MISP: consulta vazia em formato texto.** Com os eventos criados, a consulta com `returnFormat: text` continuava vazia, enquanto a mesma consulta em JSON devolvia milhares de IPs. A integração usa JSON paginado, o que também permite validar cada valor antes de usar.

**MISP: avistamento recusado.** Toda escrita voltava `You do not have permission to use this functionality`, embora a leitura funcionasse. A chave da integração tinha sido criada com *read only*, que anula qualquer permissão da role. O teste também confirmou o desenho: a quarentena aconteceu e a falha virou alerta.

**MISP: avistamento "registrado" para IP desconhecido.** No MISP 3.0, o `/sightings/add` responde HTTP 200 mesmo quando nenhum indicador tem o IP, só com uma mensagem no corpo. A primeira versão tratava qualquer 200 como sucesso e gerou um 100583 falso. Agora o script exige o objeto `Sighting` na resposta; a mensagem de "nenhum atributo" vira log informativo, e qualquer outra resposta vira erro.

**MISP: milhares de e-mails.** Um dia depois de configurado, chegaram mais de 4 mil e-mails do MISP em poucos minutos, um por evento, todos de 2019. O feed CIRCL OSINT, que traz anos de eventos já publicados, estava habilitado, e o fetch de todos os feeds o importou. O MISP manda uma notificação por evento publicado a cada usuário com *autoalert* ligado. Resolvido desabilitando o feed, reiniciando o `misp-core` para interromper a importação e desligando o *autoalert*; o agendamento passou a buscar os feeds pelo ID, em vez de `all`. A lista CTI não foi afetada: os eventos importados mantêm a data original e ficaram fora da janela de 30 dias.

**Disco do manager em 99%.** No dia seguinte à integração com o MISP, o Slack passou a receber avisos seguidos. Não eram da CTI: eram 52 alertas da regra padrão 203 (*Agent event queue is full*), do agente do servidor web, e os avisos do heartbeat dizendo `disco / em 99%`. A fila do agente lotava porque o manager, sem disco, não dava conta dos eventos; o 203 era sintoma. O `du` mostrou 25 GB em `/var/ossec/queue`: 14 GB da base de CVEs do módulo de detecção de vulnerabilidades e 11 GB de temporários em `vd_updater/tmp`. O módulo vem ligado por padrão e atualiza a base de hora em hora; os vários reinícios daquele dia (testes e `--update-cti`) interromperam atualizações no meio, e cada tentativa deixou os arquivos baixados para trás. Como o projeto não usa esse módulo, ele foi desligado no laboratório e as duas pastas apagadas com o Wazuh parado; o disco voltou a 30%. O caso valida o heartbeat: foi ele que apontou a causa, e os logs e alertas do Wazuh não tinham nada a ver com o disco.

**Disco da VM do MISP: metade do disco sem uso.** Ao subir o Zabbix, o PostgreSQL entrou em loop com `No space left on device`. O disco virtual tinha 38 GB, mas o instalador do Ubuntu Server criou o volume lógico com 19 GB e deixou o resto livre no LVM (`vgs` mostrava `VFree 19,00g`). Resolvido com `lvextend -r -l +100%FREE`, com a VM ligada e sem perda de dados; o disco foi de 100% para 51%. O MISP, que grava no mesmo disco, estava a poucos MB de travar.

**`apt` reiniciando o indexer.** Ao instalar o agente do Zabbix no manager, o `needrestart` do Ubuntu reiniciou o `wazuh-indexer` sem perguntar, e o heartbeat registrou `serviço wazuh-indexer: activating`. O alerta era verdadeiro; a causa, a instalação. O `needrestart` passou a só listar os serviços, nas duas VMs.

**Alarme do Zabbix sem chegar ao Slack.** O botão de teste do tipo de mídia funcionou, mas o alarme real falhou com `URL do webhook inválida no campo Send to`. O teste usa a URL digitada no formulário; o envio real usa a mídia do usuário, onde a URL tinha sido colada com erro. A validação no script do tipo de mídia apontou a causa na hora, em vez de um HTTP 404 genérico do Slack.

**URL do webhook exposta no Action log.** Na primeira configuração, a URL do webhook foi colocada no campo *Send to* da mídia do usuário, como na documentação da maioria dos webhooks do Zabbix. O *Action log* mostra esse campo em texto claro, como destinatário, para quem tem acesso aos relatórios; um print dele acabou compartilhado fora do Zabbix. A URL foi trocada no Slack, e o tipo de mídia passou a guardá-la no parâmetro `url`, visível só para Super admin; o *Send to* recebe um rótulo.

**Aviso de resolução não enviado.** O alarme chegava ao Slack, mas o "resolvido" não. A ação não tinha nada em *Recovery operations*: o botão *Add* dessa seção é separado do das operações normais e fica fácil de esquecer.

**Lista de hosts virando um texto só no PowerShell.** O `Get-SocBackup.ps1` chamado com `powershell -File ... -Hosts 'a','b'` recebeu `a,b` como um único host, e o `scp` tentou conectar em `usuario@IP1,usuario@IP2`. Com `-File`, o PowerShell não interpreta a lista. O script passou a separar por vírgula de qualquer forma, o que também cobre o Agendador de Tarefas.

**Backup do FortiGate: leitura não basta, e sem senha não sai.** Com um perfil só com `cfg read`, a API respondeu 403. Com `cfg read-write`, respondeu HTTP 200, mas com `config_backup_protection_required` no corpo: o FortiOS 8.0 só exporta a configuração com senha. A primeira tentativa com senha deu 400 porque o `scope` estava ao mesmo tempo na URL e no corpo; com a senha só no corpo, o backup veio. Não existe permissão "só exportar", então o token tem escrita de configuração: compensado com `trusthost` no IP do manager e arquivo `root 600`.

**Token novo colado no chat.** Ao gerar o token do usuário de backup, a saída do `generate-key` foi copiada inteira para uma conversa. O token foi gerado de novo na hora, e um teste com o antigo confirmou HTTP 401.

**Chave de backup "aceita" e recusada.** O `ssh -v` mostrava `Server accepts key` e, em seguida, `Permission denied`; o servidor registrava só `Connection reset [preauth]`. A chave tinha frase-senha, e com `BatchMode=yes` o cliente desiste sem assinar. O `ssh-keygen -p` interativo não removeu a frase na primeira tentativa; com `-N ""` pelo `cmd`, removeu. Diagnóstico rápido: `ssh-keygen -y -f <chave>` não pode pedir senha.

**Tarefa agendada que "termina com 0" e não roda.** A tarefa ficava com *LastTaskResult* `0`, sem log e sem arquivos novos, nem mesmo com uma ação mínima de `cmd /c echo`. O histórico do Agendador (desligado por padrão) mostrou o evento 325: tarefa na fila. O notebook estava na bateria, e o `New-ScheduledTaskSettingsSet` cria tarefas com `DisallowStartIfOnBatteries` ligado. Antes de achar isso, a suspeita caiu nas aspas do `-Command`; a troca para `-File` com log próprio ficou, porque é mais robusta de qualquer forma.

**`^M` no `authorized_keys`.** A chave copiada pelo pipe do PowerShell entrou com fim de linha do Windows. O `sshd` aceitou mesmo assim, mas o arquivo foi limpo com `sed -i 's/\r$//'`.

**Evasão da quarentena pela URL (achado do teste de regressão).** Na primeira rodada automática, o SQLi do `.101` gerou a 100515, mas nunca chegou ao script de quarentena, e nenhuma linha apareceu no log da automação. O `ossec.log` tinha `Invalid username 'admin&password=...'. Possible logging attack`: o decoder do FortiGate tinha extraído o campo `user` de dentro da URL (`?user=admin&password=...`), e o analysisd se recusou a passar esse "usuário" para um script. Qualquer atacante poderia evitar o bloqueio com `user=` e um caractere especial na URL ou no User-Agent. Nos testes manuais de dias antes, a quarentena do mesmo cenário tinha funcionado, o que mostra o valor de repetir os testes. Corrigido com o patch do decoder; a rodada seguinte passou.

**Remoção atrasada: notebook suspenso.** Numa rodada, um IP de 5 minutos só saiu da quarentena 23 minutos depois. Os `delete` do execd chegaram em lotes, às 19:43 e às 19:59, e o cron não registrou nada entre 19:20 e 20:00. O `journalctl` mostrou `Clock change detected` e `Forward time jump detected!` exatamente nesses horários: o notebook do laboratório, na bateria, suspendeu com as VMs. Não era defeito, mas a conferência dizia `erro`; ela passou a checar saltos de relógio na janela e a marcar esses casos como inconclusivos.

**Duas rodadas numa janela.** O timer com `Persistent=true` rodou os cenários sozinho quando o Kali ligou, e logo depois uma rodada manual foi disparada. A conferência avaliou as duas numa janela só, e quatro IPs já estavam na 2ª ocorrência. O resultado ficou correto (`ok`), mas com menos remoções cobradas; vale lembrar disso ao ler o resumo.

**Relógio do FortiGate.** A VM estava com fuso do Pacífico e, depois de suspensa, com a data do dia anterior. Os logs chegavam ao Wazuh com horário inconsistente. Fuso e NTP agora fazem parte da configuração.

## O que mudaria em produção

- Zabbix em VM própria, com certificados de CA interna para os agentes (em vez de PSK) e para a interface; monitoramento também do FortiGate (SNMP ou API) e do servidor web.
- Disco dimensionado para a detecção de vulnerabilidades (a base passa de 10 GB), com o módulo ligado e os reinícios do `--update-cti` fora da janela de atualização da base.
- MISP com certificado de uma CA interna, backup do banco e, se a equipe participar de uma comunidade, um *sharing group* para publicar de forma revisada os IPs que mais aparecem nas quarentenas.
- Alertas de nível 14+ abrindo chamado automaticamente, além do Slack.
