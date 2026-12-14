# Segurança

## Segredos

Nenhum token, senha ou URL de webhook real deve entrar no repositório. Os valores ficam em:

| Segredo | Arquivo no servidor | Permissão |
|---|---|---|
| Token da API do FortiGate | `/var/ossec/etc/fortigate-quarantine.conf` | `root:wazuh 640` |
| URL do webhook do Slack | `/var/ossec/etc/ossec.conf` | padrão do Wazuh |

Antes de cada commit, vale rodar um scanner como o [gitleaks](https://github.com/gitleaks/gitleaks):

```bash
gitleaks detect --source . -v
```

Se um segredo for commitado por engano, considere-o vazado: revogue o token no FortiGate (`execute api-user generate-key` gera um novo) ou o webhook no Slack, e só depois limpe o histórico.

## Reportar um problema

Abra uma issue sem incluir dados sensíveis, ou use o recurso de *private vulnerability reporting* do GitHub neste repositório.
