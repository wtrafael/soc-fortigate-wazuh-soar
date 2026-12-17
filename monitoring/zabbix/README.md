# Métricas e tendência com Zabbix

O heartbeat avisa quando algo já quebrou. O Zabbix guarda a série histórica, para mostrar o problema chegando: disco subindo dia a dia, fila do analysisd crescendo, eventos descartados. No laboratório, ele roda em Docker na mesma VM do MISP e monitora essa VM e o Wazuh Manager.

| Arquivo | Onde vai |
|---|---|
| [`compose.yaml`](compose.yaml), [`.env.example`](.env.example) | VM do Zabbix, em `/opt/zabbix` |
| [`wazuh-metrics.sh`](wazuh-metrics.sh) | manager, em `/usr/local/sbin` (cron a cada minuto) |
| [`zabbix_agent2-wazuh.conf`](zabbix_agent2-wazuh.conf) | manager, em `/etc/zabbix/zabbix_agent2.d/wazuh.conf` |
| [`template-wazuh-manager.yaml`](template-wazuh-manager.yaml) | importado na interface (*Data collection → Templates*) |
| [`mediatype-slack-webhook.yaml`](mediatype-slack-webhook.yaml) | importado na interface (*Alerts → Media types*) |

## Desenho

- **Zabbix 8.0 LTS** com PostgreSQL, em três containers com limite de memória (cerca de 1,1 GB no total), para caber ao lado do MISP numa VM de 4 GB.
- **Agentes só ativos.** Os agentes conectam no servidor (porta 10051); nenhuma porta nova precisa ser aberta nos hosts monitorados.
- **PSK por host.** A conexão entre agente e servidor usa TLS com chave compartilhada. Sem ela, o agente ativo se identifica só pelo nome, e qualquer máquina da rede poderia mandar métricas falsas em nome do manager (por exemplo, "0 eventos descartados" enquanto o Wazuh perde eventos).
- **Métricas do Wazuh por arquivo intermediário.** Os arquivos de estado do Wazuh (`wazuh-analysisd.state`, `wazuh-remoted.state`) só são legíveis pelo grupo `wazuh`. Pôr o usuário `zabbix` nesse grupo daria a ele leitura do token do FortiGate e das chaves do MISP e do AbuseIPDB. Em vez disso, o `wazuh-metrics.sh` roda como root e grava só números em `/var/lib/wazuh-metrics/metrics.json`, que o agente lê.
- **Contadores viram taxa.** Os arquivos de estado acumulam desde a subida do daemon; o template calcula eventos por segundo. Depois de um reinício, a primeira diferença negativa é descartada.
- **Alertas no mesmo canal do Slack**, por webhook de entrada (e não pela mídia nativa, que pede token de bot). A URL fica no parâmetro `url` do tipo de mídia, que só o Super admin vê. O campo *Send to* da mídia do usuário recebe só um rótulo, porque ele aparece em texto claro no *Action log*.

## Instalação

**Servidor (VM do MISP ou outra):**

```bash
sudo mkdir -p /opt/zabbix/ssl && cd /opt/zabbix
sudo cp <repo>/monitoring/zabbix/compose.yaml .
sudo bash -c 'umask 077; printf "POSTGRES_PASSWORD=%s\n" "$(openssl rand -base64 24 | tr -d "/+=")" > .env'

# HTTPS: certificado com o IP da VM no SAN. A interface roda com GID 1995.
sudo cp server.crt ssl/ssl.crt && sudo cp server.key ssl/ssl.key
sudo chgrp 1995 ssl/ssl.key && sudo chmod 640 ssl/ssl.key
sudo openssl dhparam -out ssl/dhparam.pem 2048

sudo docker compose up -d
```

Interface em `https://<IP>:8443`, login inicial `Admin` / `zabbix`: troque a senha no primeiro acesso.

**Agente no Wazuh Manager:**

```bash
wget https://repo.zabbix.com/zabbix/8.0/release/ubuntu/pool/main/z/zabbix-release/zabbix-release_latest_8.0+ubuntu24.04_all.deb
sudo dpkg -i zabbix-release_latest_8.0+ubuntu24.04_all.deb && sudo apt-get update && sudo apt-get install -y zabbix-agent2

sudo install -o root -g root -m 755 monitoring/zabbix/wazuh-metrics.sh /usr/local/sbin/
sudo install -m 644 monitoring/zabbix/zabbix_agent2-wazuh.conf /etc/zabbix/zabbix_agent2.d/wazuh.conf
echo '* * * * * root /usr/local/sbin/wazuh-metrics.sh' | sudo tee /etc/cron.d/wazuh-metrics

sudo sed -i 's/^Server=.*/Server=IP_DO_ZABBIX/; s/^ServerActive=.*/ServerActive=IP_DO_ZABBIX/; s/^Hostname=.*/Hostname=wazuh-manager/' /etc/zabbix/zabbix_agent2.conf
sudo systemctl enable --now zabbix-agent2
```

**PSK em cada agente** (a chave fica só na VM e na interface):

```bash
sudo bash -c 'umask 077; openssl rand -hex 32 > /etc/zabbix/zabbix_agent2.psk'
sudo chown zabbix:zabbix /etc/zabbix/zabbix_agent2.psk && sudo chmod 400 /etc/zabbix/zabbix_agent2.psk
printf '%s\n' 'TLSConnect=psk' 'TLSAccept=psk' 'TLSPSKIdentity=PSK-wazuh-manager' 'TLSPSKFile=/etc/zabbix/zabbix_agent2.psk' \
  | sudo tee /etc/zabbix/zabbix_agent2.d/psk.conf
```

Na aba *Encryption* do host: *Connections to host* PSK, a mesma identidade e a mesma chave. Para trocar sem perder coleta, marque primeiro *No encryption* e *PSK* em *Connections from host*, reinicie o agente e, quando a coluna *Agent encryption* mostrar PSK, deixe só *PSK*.

Na VM do próprio servidor, o agente usa `ServerActive=127.0.0.1` e `Server=127.0.0.1,172.16.0.0/12` (a faixa da rede do Docker).

**Na interface:**

1. Importe o template e o tipo de mídia. No tipo de mídia, troque o valor do parâmetro `url` pela URL do webhook.
2. Crie os hosts com o mesmo nome do `Hostname` dos agentes: `wazuh-manager` com *Linux by Zabbix agent active* e *Wazuh manager by Zabbix agent active*; os outros só com o template do Linux. Desabilite o host padrão *Zabbix server*.
3. No usuário que recebe os alertas: mídia *Slack (webhook de entrada)*, com um rótulo em *Send to* (por exemplo, `canal-soc`; **nunca a URL**) e severidade a partir de *Warning*.
4. Ação de trigger com severidade ≥ *Warning*, enviando para esse usuário, e uma linha em *Recovery operations* (*Notify all involved*), sem a qual o aviso de resolução não é enviado.

Antes de instalar pacotes em VMs com serviços críticos, configure o `needrestart` para só listar o que precisa reiniciar:

```bash
echo "\$nrconf{restart} = 'l';" | sudo tee /etc/needrestart/conf.d/90-somente-listar.conf
```

## O que o template mede

| Item | Alarme |
|---|---|
| eventos recebidos, processados e alertas por segundo | - |
| eventos descartados pelo analysisd | qualquer descarte (alta) |
| mensagens descartadas pelo remoted | qualquer descarte (alta) |
| uso das filas de eventos, regras e alertas | fila de eventos > 70% por 5 min (aviso) |
| idade do arquivo de estado do analysisd | > 2 min: analysisd parado (alta) |
| sessões TCP de agentes | nenhuma por 10 min (média) |
| falhas e quarentenas da automação na última hora | - |
| entradas da lista CTI | queda de mais de 50% entre coletas (aviso) |
| chegada das métricas | 10 min sem dados (média) |

Disco, memória, CPU e rede vêm do template oficial do Linux. Os itens de espaço por partição aparecem na primeira hora, depois da descoberta automática.

## Em produção

Com muitos hosts, troque a PSK por certificados assinados por uma CA interna: cada agente tem o próprio certificado, e revogar um não exige trocar chaves nos outros.
