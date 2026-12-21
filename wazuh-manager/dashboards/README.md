# Painel do Wazuh Dashboard

`soc-dashboard.ndjson` cria o painel **SOC: FortiGate + Wazuh**, com 7 visualizações e uma busca salva, todas sobre o padrão de índice `wazuh-alerts-*`:

| Painel | O que mostra |
|---|---|
| Alertas de ataque | Total das regras de ataque (WAF, Apache, CTI, FIM) no período |
| Quarentenas aplicadas | Linhas `add` do script de quarentena (regra 100580) |
| Falhas da automação | Regra 100581; o esperado é zero |
| Alertas por regra ao longo do tempo | Todas as regras do projeto, empilhadas por ID |
| Origens mais ativas | Top 10 IPs de origem das regras de ataque |
| Técnicas MITRE ATT&CK | Contagem por técnica, a mesma do [mapa de cobertura](../../docs/COBERTURA-ATTACK.md) |
| Assinaturas do WAF | Top 10 assinaturas que bloquearam requisições |
| Eventos da automação | Últimos eventos de quarentena, MISP, retenção, heartbeat, backup e regressão |

O período padrão é de 7 dias, gravado no painel.

## Importar

1. No Wazuh Dashboard: menu ☰ → **Dashboard management** → **Dashboards Management** → **Saved objects** → **Import**.
2. Escolha `soc-dashboard.ndjson`, marque **Check for existing objects** e confirme.
3. Se o seu padrão de índice tiver outro ID, a importação pergunta qual usar: escolha o de `wazuh-alerts-*`.
4. Em **Index patterns** → `wazuh-alerts-*`, clique em **Refresh field list**. Os campos `data.ar_status` e `data.ar_msg` só existem no padrão depois dessa atualização; sem ela, a busca da automação aparece sem colunas.
5. Abra o painel em ☰ → **Explore** → **Dashboards** → **SOC: FortiGate + Wazuh**.

Os IDs dos objetos são fixos (`soc-*`). Importar uma versão nova com **Overwrite** atualiza o painel sem duplicar.

## Exportar depois de editar

Se você mudar o painel pela interface, exporte em **Saved objects** (selecione o painel, **Export**, com **Include related objects**) e substitua o arquivo. Antes de versionar, confira que o export não trouxe IPs de produção em filtros fixados.
