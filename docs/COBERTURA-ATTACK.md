# Cobertura MITRE ATT&CK

O que o projeto detecta, o que bloqueia sozinho e, principalmente, o que fica de fora. O mapa visual está em [`attack-navigator-layer.json`](attack-navigator-layer.json): abra o [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), escolha *Open Existing Layer → Upload from local* e envie o arquivo.

O escopo é um servidor web publicado atrás do FortiGate. A cobertura é estreita de propósito: acesso inicial pela aplicação e o que vem logo antes e logo depois. Não é um SOC completo.

## Coberto

| Técnica | Tática | Regras | Resposta | Validação |
|---|---|---|---|---|
| T1595 Varredura ativa (IP de lista de ameaças) | Reconhecimento | 100550, 100551 | quarentena | regressão semanal (`.250`) |
| T1595.002 Varredura de vulnerabilidades | Reconhecimento | 100516, 100520 | quarentena na repetição | regressão semanal (`.106`) |
| T1190 Exploração de aplicação exposta | Acesso inicial | 100510, 100515, 100517, 100520, 100561 | quarentena | regressão semanal (`.101`, `.102`, `.103`, `.105`) |
| T1059.004 Shell Unix | Execução | 100517, 100561 | quarentena | regressão semanal (`.102`, `.105`) |
| T1110 Força bruta | Acesso a credenciais | 100570 | quarentena | regressão semanal (`.104`) |
| T1505.003 Web shell | Persistência | 100560 | só alerta | teste manual |

O web shell não tem resposta automática porque o evento de FIM não traz IP de origem; quem investiga cruza o horário com o log do Apache ([runbook](RUNBOOK.md)). Ele fica fora do teste de regressão porque o arquivo teria de ser criado no servidor web, fora do alcance do Kali.

## Limites dentro do que é coberto

- **Força bruta distribuída:** a 100570 conta falhas por IP. Um ataque que use um IP por tentativa não dispara.
- **Primeira requisição:** o bloqueio é reativo. A requisição que dispara a regra chega ao WAF; a quarentena vale a partir das seguintes. A lista CTI antecipa isso só para IPs já conhecidos.
- **Aplicação da quarentena:** o FortiGate leva alguns segundos para aplicar o grupo a conexões novas. Numa rajada curta, as primeiras requisições depois do alerta ainda passam pelo WAF (e são barradas por ele, não pela quarentena).
- **Assinaturas:** o WAF não pega tudo (`?cmd=id` passou e só foi visto no Apache). Por isso as duas camadas.

## Lacunas priorizadas

| Técnica | Por que importa aqui | Como cobrir |
|---|---|---|
| T1071.001 C2 por protocolo web | Um servidor web comprometido costuma falar com o atacante para fora. A regra de CTI olha só a origem do tráfego. | Regra de CTI no destino (`dstip`) do tráfego que sai da DMZ. É o próximo passo mais barato. |
| T1046 Descoberta de serviços | Varredura de portas contra a DMZ aparece nos logs de tráfego negado do FortiGate, mas nada correlaciona. | Regra de frequência por `srcip` sobre tráfego negado. |
| T1105 Transferência de ferramentas | Depois da exploração, o atacante baixa ferramentas com `curl` ou `wget` pelo usuário do Apache. | auditd (ou Sysmon for Linux) no servidor web e regra para execução desses binários pelo usuário do serviço. |
| T1068 Escalada de privilégio | Do usuário do Apache para root. | Regras padrão do Wazuh para `sudo`/`su` já existem no agente, mas não foram validadas no laboratório; validar e incluir no teste de regressão. |
| T1499 Negação de serviço | A aplicação não tem limite de taxa. | Limite de taxa no perfil do WAF e regra para os eventos gerados. |

## Coerência com as regras

O CI confere que toda técnica declarada em `<mitre>` nas regras está no mapa com pontuação, para que os dois não se desencontrem.
