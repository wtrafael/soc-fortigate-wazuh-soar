# Backup e restauração

O que se perde se uma VM sumir, e como voltar. O backup é diário, cifrado para uma chave pública e puxado para uma máquina fora das VMs.

| Arquivo | Onde vai |
|---|---|
| [`soc-backup.sh`](soc-backup.sh) | cada VM, em `/usr/local/sbin` (cron diário) |
| [`zabbix_agent2-backup.conf`](zabbix_agent2-backup.conf) | cada VM, em `/etc/zabbix/zabbix_agent2.d/soc-backup.conf` |
| [`template-soc-backup.yaml`](template-soc-backup.yaml) | importado no Zabbix |
| [`Get-SocBackup.ps1`](Get-SocBackup.ps1) | máquina que guarda os backups (Windows) |

## O que entra

| Máquina | Conteúdo |
|---|---|
| FortiGate (a partir do manager) | configuração completa pela API REST, já cifrada pelo próprio FortiGate com a senha de `/etc/soc-backup/fgt-backup.pass`, que entra no backup |
| Wazuh Manager | `/var/ossec/etc` inteiro (ossec.conf, regras, decoders, listas, `client.keys`, `.conf` da quarentena e chaves), script de quarentena, integração do Slack, estado da quarentena, rsyslog TLS e certificados, AppArmor, logrotate, configs e certificados do indexer, filebeat e dashboard |
| VM do MISP e do Zabbix | dump do banco do MISP (`mysqldump --single-transaction`, sem parar o serviço), dump do banco do Zabbix, `.env`, compose e certificados |
| Todas | `/etc/cron.d`, `/usr/local/sbin`, `/etc/zabbix` (com a PSK), `/etc/netplan`, `needrestart` e um `MANIFESTO.txt` com versões e caminhos |

**Fora do backup:** os alertas indexados no `wazuh-indexer`. Eles já têm retenção própria (ISM, 30 e 90 dias) e, para um laboratório, a perda do histórico numa reconstrução é aceitável. Em produção, use snapshots do OpenSearch num repositório externo. Também ficam de fora os anexos do MISP (não usados aqui) e as imagens Docker, que se baixam de novo.

## Por que cifrado com chave pública

O backup carrega segredos: token do FortiGate, chaves do MISP e do AbuseIPDB, PSK do Zabbix, `.env` com senhas de banco. Com `openssl cms` e um certificado, cada VM consegue **cifrar** sem conseguir **decifrar**: a chave privada fica só no cofre e na máquina que guarda os backups. Um backup copiado de uma VM comprometida, ou de um compartilhamento mal configurado, não revela nada.

## Instalação

**1. Gerar o par de chaves** (uma vez, em qualquer VM):

```bash
umask 077
openssl req -x509 -newkey rsa:4096 -nodes -days 3650 -subj "/CN=soc-backup" \
  -keyout /tmp/backup-key.pem -out /tmp/backup-cert.pem
```

Copie `/tmp/backup-key.pem` para a máquina dos backups e para o cofre, e apague da VM com `shred -u /tmp/backup-key.pem`. O certificado (`backup-cert.pem`) é público e vai para todas as VMs.

**2. Em cada VM:**

```bash
sudo install -d -m 755 /etc/soc-backup
sudo install -m 644 backup-cert.pem /etc/soc-backup/
sudo install -o root -g root -m 755 soc-backup.sh /usr/local/sbin/
echo '17 3 * * * root /usr/local/sbin/soc-backup.sh' | sudo tee /etc/cron.d/soc-backup
sudo /usr/local/sbin/soc-backup.sh && ls -l /var/backups/soc/
```

Os arquivos ficam em `/var/backups/soc` como `root:adm 640` (o usuário que puxa por `scp` precisa estar no grupo `adm`), com 7 dias de retenção local.

**FortiGate (opcional, no manager):** crie o usuário de API `soc-backup` como em [`fortigate/cli-configuration.txt`](../fortigate/cli-configuration.txt) e guarde o token e uma senha de backup:

```bash
sudo bash -c 'read -rsp "Token soc-backup: " T; echo; umask 077; printf %s "$T" > /etc/soc-backup/fgt-backup.token'
sudo bash -c 'umask 077; openssl rand -base64 24 | tr -d "/+=" > /etc/soc-backup/fgt-backup.pass'
```

Guarde a senha também no cofre: sem ela, o `fortigate.conf` não se restaura. O token não entra no backup (gera-se outro); a senha entra, para que a restauração dependa só da chave privada. O `MANIFESTO.txt` e o log passam a mostrar o papel `fortigate`.

**3. Monitoramento:** copie `zabbix_agent2-backup.conf` para `/etc/zabbix/zabbix_agent2.d/soc-backup.conf`, reinicie o agente, importe o template e associe-o aos hosts. Alarmes: backup com mais de 26 h e backup que encolheu mais de 50%. No manager, uma falha também vira `soc-backup: erro:` no `active-responses.log` e o alerta 100581.

**4. Na máquina dos backups (Windows):**

Uma chave SSH só para puxar backups, sem frase-senha (a tarefa agendada não tem quem a digite). O que a protege é a restrição no servidor: aceita só a partir do IP da máquina dos backups, sem shell nem túnel, e só um sftp **somente leitura**.

```powershell
cmd /c 'ssh-keygen -t ed25519 -C "soc-backup-pull" -N "" -f "%USERPROFILE%\.ssh\soc-backup-pull"'
$k = Get-Content "$env:USERPROFILE\.ssh\soc-backup-pull.pub"
$linha = 'from="IP_DA_MAQUINA_DOS_BACKUPS",restrict,command="/usr/lib/openssh/sftp-server -R" ' + $k
foreach ($h in 'usuario@IP_DO_MANAGER','usuario@IP_DO_MISP') { $linha | ssh $h "cat >> ~/.ssh/authorized_keys" }
```

Confira a frase-senha vazia com `ssh-keygen -y -f <chave>`: se pedir senha, o modo não interativo falha com `Permission denied` logo depois de `Server accepts key`.

Teste:

```powershell
$id = "$env:USERPROFILE\.ssh\soc-backup-pull"
$null | ssh -i $id -o IdentitiesOnly=yes -o BatchMode=yes usuario@IP_DO_MANAGER hostname   # nada impresso
.\Get-SocBackup.ps1 -Hosts 'usuario@IP_DO_MANAGER','usuario@IP_DO_MISP' -Identidade $id -Verificar -Chave .\chave\backup-key.pem
```

Tarefa agendada, com `-File` e log próprio (redirecionar com `*>>` dentro de `-Command` não funciona bem no Agendador) e com permissão para rodar na bateria: o padrão do Windows é **não iniciar** tarefas fora da tomada, e o *LastTaskResult* continua `0`, como se tivesse rodado.

```powershell
$bk = "$env:USERPROFILE\Documents\soc-backups"
$a = "-NoProfile -ExecutionPolicy Bypass -File `"$bk\Get-SocBackup.ps1`" -Hosts usuario@IP_DO_MANAGER,usuario@IP_DO_MISP " +
     "-Identidade `"$env:USERPROFILE\.ssh\soc-backup-pull`" -Verificar -Chave `"$bk\chave\backup-key.pem`" -Log `"$bk\get-socbackup.log`""
$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName 'SOC - puxar backups' -Settings $s -Trigger (New-ScheduledTaskTrigger -Daily -At 04:30) `
  -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $a)
```

Para conferir se a tarefa roda de verdade, conte as execuções no log (`Select-String -Path get-socbackup.log -Pattern 'Hora de in'`) antes e depois de `Start-ScheduledTask`. Com o histórico do Agendador ligado (`wevtutil set-log Microsoft-Windows-TaskScheduler/Operational /enabled:true`), o evento 325 indica tarefa na fila, sem iniciar.

## Restauração

Decifrar (Linux, ou o `openssl.exe` do Git for Windows):

```bash
openssl cms -decrypt -binary -inform DER -in wazuh.tar.gz.p7m -inkey backup-key.pem -out wazuh.tar.gz
mkdir restore && tar -xzf wazuh.tar.gz -C restore
cat restore/MANIFESTO.txt
```

**Wazuh Manager** (numa VM nova com a mesma versão do Wazuh, ver `MANIFESTO.txt`):

```bash
sudo systemctl stop wazuh-manager
sudo rsync -a restore/var/ossec/ /var/ossec/
sudo rsync -a restore/etc/rsyslog.d/ restore/etc/rsyslog-tls /etc/   # idem para os outros /etc
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl start wazuh-manager
sudo /var/ossec/active-response/bin/fortigate-quarantine.py --healthcheck
```

O `client.keys` restaurado mantém o cadastro dos agentes: eles reconectam sem novo registro.

**FortiGate:** em *System → Configuration → Restore*, envie o `fortigate.conf` e informe a senha de `fgt-backup.pass` (restaurado em `etc/soc-backup/`). O FortiGate reinicia com a configuração. Na CLI: `execute restore config` com o arquivo num servidor TFTP/FTP e a mesma senha.

**Banco do MISP:**

```bash
cd /opt/misp-docker
gunzip -c misp.sql.gz | sudo docker compose exec -T db sh -c 'exec mysql -uroot -p"$MYSQL_ROOT_PASSWORD" "${MYSQL_DATABASE:-misp}"'
sudo docker compose restart misp-core
```

**Banco do Zabbix:**

```bash
cd /opt/zabbix
sudo docker compose stop server web
gunzip -c zabbix.sql.gz | sudo docker compose exec -T postgres psql -U zabbix -d zabbix
sudo docker compose start server web
```

## Teste de restauração

Um backup só vale se a restauração foi testada. O teste mínimo, sem mexer em nada que está rodando:

1. Decifrar o backup do manager na máquina dos backups e comparar o `sha256` de um arquivo restaurado (por exemplo, `local_rules.xml`) com o do manager.
2. Importar o dump do MISP num MariaDB temporário e comparar o número de eventos e atributos com a instância real.

No laboratório, o `local_rules.xml` decifrado no Windows teve o mesmo SHA-256 do arquivo no manager, e o dump do MISP (150 MB compactado) voltou com 1.197 eventos e 281.373 atributos, iguais à instância real, e a importação levou 1 min 30 s:

```bash
docker run -d --name restore-test --memory 512m -e MARIADB_ROOT_PASSWORD=teste -e MARIADB_DATABASE=misp mariadb:10.11
gunzip -c misp.sql.gz | docker exec -i restore-test mariadb -uroot -pteste misp
docker exec restore-test mariadb -uroot -pteste misp -e "select count(*) from events; select count(*) from attributes;"
docker rm -f restore-test && shred -u misp.sql.gz
```

Repita a cada mudança grande e, no mínimo, uma vez por trimestre.
