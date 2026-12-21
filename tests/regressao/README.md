# Teste de regressão das detecções

Uma atualização do Wazuh, do FortiOS ou de uma regra pode quebrar uma detecção sem nenhum erro aparente. Este teste roda os cenários de ataque de [`tests/run-scenarios.sh`](../run-scenarios.sh) uma vez por semana e confere, no manager, se cada um gerou a regra esperada, se o IP foi para a quarentena e se saiu no prazo.

| Arquivo | Onde vai |
|---|---|
| [`kali/soc-regressao.service`](kali/soc-regressao.service), [`kali/soc-regressao.timer`](kali/soc-regressao.timer) | Kali, em `/etc/systemd/system`; o roteiro em `/opt/soc/run-scenarios.sh` |
| [`soc-regressao.sh`](soc-regressao.sh) | manager, em `/usr/local/sbin` (cron a cada 10 minutos) |

## Por que orientado a evento

O Kali não alcança o manager (redes separadas pelo FortiGate, sem política sobrando na licença de avaliação), então não tem como avisar que terminou. E as VMs de laboratório nem sempre estão ligadas no horário marcado. Por isso:

- o Kali roda os cenários pelo timer semanal; com `Persistent=true`, se estava desligado, roda logo que liga;
- o manager procura, a cada 10 minutos, alertas dos IPs de teste nas últimas 3 horas. Quando acha uma rodada nova e já se passaram 15 minutos do primeiro alerta, confere uma única vez;
- rodar os cenários à mão também dispara a conferência.

## O que é conferido

| Cenário (origem) | Regra esperada | Quarentena |
|---|---|---|
| CTI (`.250`) | 100550 ou 100551 | sim |
| SQLi com dados pessoais na URL (`.101`) | 100515 | sim |
| Injeção de comando (`.102`) | 100517 | sim |
| Rajada de XSS (`.103`) | 100515 | sim |
| Força bruta (`.104`) | 100570 | sim |
| RCE visto só no Apache (`.105`) | 100561 | sim |
| Scanner (`.106`) | 100516 e 100520 | sim (pela 100520) |

Quarentenas de 1ª ocorrência (5 minutos) também precisam ter sido removidas dentro da janela. Reincidências (1 h ou 24 h) não são cobradas, porque o bloqueio dura mais que a janela. Para trocar os cenários, use `/etc/soc-regressao.conf`, uma linha por cenário: `IP regra[|regra] q|-`.

O FIM (100560) fica de fora: o arquivo teria de ser criado no servidor web, fora do alcance do Kali.

## Resultado

Uma linha `soc-regressao:` no `active-responses.log`:

- `ok: regressao de <data>: 8/8 detecções, 7/7 quarentenas, N/N remoções`: atualiza `/var/lib/soc-regressao/ultimo-sucesso`, lido pelo Zabbix;
- `erro: ...; faltou: <o quê>`: alerta 100581 no Slack;
- `aviso: ... inconclusiva, o relógio saltou na janela`: houve um salto de relógio (VM suspensa) durante a rodada, e a falta não prova defeito. Sem alerta.

O Zabbix alarma se passar 8 dias sem um `ok`.

## Instalação

**Manager:**

```bash
sudo install -o root -g root -m 755 tests/regressao/soc-regressao.sh /usr/local/sbin/
echo '*/10 * * * * root /usr/local/sbin/soc-regressao.sh' | sudo tee /etc/cron.d/soc-regressao
```

**Kali** (ajuste IP do servidor e interface no `.service`):

```bash
sudo install -D -m 755 tests/run-scenarios.sh /opt/soc/run-scenarios.sh
sudo cp tests/regressao/kali/soc-regressao.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now soc-regressao.timer
sudo systemctl start soc-regressao.service    # primeira rodada
```

Em laboratório num notebook, deixe-o na tomada e sem suspensão durante a rodada: a VM suspensa congela o cron e os timeouts do execd, e a quarentena dura mais que o previsto.
