# Teste de balanceamento do legítimo interesse — Berga Sentinel (modelo)

> Versão 1.7 (dezembro de 2026; 1.7 inclui o IP e a porta do aparelho nos alertas de rede; 1.6 inclui o programa e a versão que cada serviço anuncia, o título da página inicial e os dados públicos do certificado; 1.5 inclui o histórico de cada dispositivo da rede e das mudanças observadas; 1.4 inclui o tipo e o modelo que os aparelhos anunciam na rede; 1.1 inclui a varredura de rede no servidor; 1.2 inclui os controles de proteção do Windows; 1.3 inclui regra de entrada do firewall, contagem de contas locais e antivírus registrados), **sem revisão de advogado** (veja
> [README.md](README.md)). Modelo para a empresa cliente preencher, assinar e
> guardar antes de instalar o agente. Segue as três fases do Guia Orientativo
> sobre Legítimo Interesse da ANPD (fevereiro de 2024): finalidade, necessidade,
> balanceamento e salvaguardas. A ANPD pode pedir este registro (art. 10, § 3º,
> e art. 37 da LGPD).

**Controlador:** [RAZÃO SOCIAL], CNPJ [NÚMERO]
**Responsável pela avaliação:** [NOME E CARGO]
**Data:** [DATA] **Revisar em:** [DATA, no máximo 12 meses] ou ao ativar novos grupos de coleta

## 1. Finalidade

| Pergunta | Resposta |
| --- | --- |
| Qual o interesse? | Proteger equipamentos, sistemas e informações da Empresa, encontrando computadores com antivírus, firewall, UAC ou atualizações desligados ou atrasados. |
| É legítimo e lícito? | Sim. A LGPD obriga o controlador a adotar medidas de segurança (art. 46) e admite o legítimo interesse para apoiar as atividades do controlador (art. 10, I). |
| É concreto e atual? | [Descrever: número de computadores, incidentes anteriores, exigências de clientes, seguradora ou auditoria.] |
| Grupos de coleta ativados | [identity, cpu, ram, firewall, active_profiles, defender, uac, updates_service, updates_last, services, bitlocker, secure_boot, remote_desktop, reboot_pending, guest_account, smb1, updates_pending, firewall_inbound, local_accounts, antivirus; hostname, disks, interfaces se ativados] |

## 2. Necessidade

| Pergunta | Resposta |
| --- | --- |
| Os dados são o mínimo para a finalidade? | Sim. Só estado técnico do Windows; nenhum conteúdo, navegação, conta de usuário, IP ou MAC. Grupos opcionais só se a TI precisar do inventário. |
| Há forma menos invasiva? | Verificação manual é inviável em escala e não detecta a tempo; o agente só lê configurações. |
| Por quanto tempo? | [90] dias; o último resumo enquanto o computador estiver em uso. |

## 3. Balanceamento e salvaguardas

| Pergunta | Resposta |
| --- | --- |
| O titular espera esse tratamento? | Sim, em computador corporativo e com aviso prévio ([CANAL ONDE O AVISO FOI DIVULGADO]). |
| Há dados sensíveis, de crianças ou adolescentes? | Não. (Se houver, o legítimo interesse não pode ser usado.) |
| Riscos ao titular | Baixos: o nome do computador pode identificar o usuário; os dados não são usados para avaliar desempenho. |
| Salvaguardas | Aviso de privacidade prévio; agente somente leitura; mTLS; fila cifrada; acesso só da TI com login individual; retenção automática; canal para o titular se opor. |
| Varredura de rede (se usada) | [Sim/Não; envio ao servidor sim/não.] Registra IP, MAC, fabricante, nome, portas abertas, o tipo/modelo que cada aparelho anuncia na rede e o programa/versão, título da página inicial e certificado públicos dos serviços, inclusive celulares e visitantes no Wi-Fi. Necessária para achar dispositivos desconhecidos ou expostos. Não acessa conteúdo nem tenta senhas; só rede privada autorizada; mesma retenção; aviso também a visitantes. Risco: o nome do celular pode conter o nome do dono. |
| Conclusão | [O interesse prevalece / não prevalece], assinado por [NOME]. |
