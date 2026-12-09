# Documentos legais do Berga Sentinel (RASCUNHO)

> **Atenção: rascunhos, não usar com clientes sem revisão de advogado.**
> Estes textos foram escritos a partir do que o código faz hoje (versão
> 0.2.0rc1) para servir de ponto de partida. Eles não são aconselhamento
> jurídico. Antes de assinar ou publicar, um advogado com experiência em
> contratos de software e LGPD precisa revisar e adaptar cada documento.

| Documento | Para quem | Quando usar |
| --- | --- | --- |
| [LICENCA_DE_USO.md](LICENCA_DE_USO.md) | Empresa cliente | Contrato de licença de uso (EULA) do software, proprietário |
| [ACORDO_DE_TRATAMENTO_DE_DADOS.md](ACORDO_DE_TRATAMENTO_DE_DADOS.md) | Empresa cliente | Anexo à licença quando o fornecedor hospeda ou opera o servidor (o fornecedor age como operador na LGPD) |
| [AVISO_DE_PRIVACIDADE.md](AVISO_DE_PRIVACIDADE.md) | Funcionários e usuários dos computadores monitorados, e operadores do painel | Modelo que o cliente adapta e divulga internamente; explica o que o agente coleta |

## Como os papéis da LGPD se encaixam

- **Cliente (empresa que instala o agente):** controlador. Decide quais
  computadores monitorar, quais grupos de coleta ligar e por quanto tempo
  guardar os dados. Precisa informar os funcionários e ter base legal.
- **Fornecedor do Sentinel:** operador, somente quando hospeda ou opera o
  servidor em nome do cliente. Quando o cliente instala o servidor na própria
  infraestrutura e o fornecedor não tem acesso aos dados, o fornecedor é apenas
  licenciante do software e o acordo de tratamento de dados não é necessário
  (mas pode ser útil para suporte com acesso remoto).

## Campos a preencher

Todos os documentos usam marcadores entre colchetes, por exemplo
`[RAZÃO SOCIAL DO LICENCIANTE]`, `[CNPJ]`, `[E-MAIL DE PRIVACIDADE]`,
`[CIDADE/UF DO FORO]`, `[PRAZO DE RETENÇÃO]`. Nenhum dado pessoal do autor foi
colocado nos textos de propósito.

## Pontos para o advogado decidir

1. Forma de contratação: licença por endpoint/assinatura, aceite eletrônico
   (clique) ou contrato assinado; preço e reajuste ficam fora destes textos.
2. Limite de responsabilidade (hoje: valor pago nos últimos 12 meses) e se ele
   vale diante do Código de Defesa do Consumidor quando o cliente for pequeno.
3. Base legal que o cliente usará para monitorar os computadores (legítimo
   interesse com teste de balanceamento, ou cumprimento de obrigação de
   segurança, art. 7º e art. 46 da LGPD) e se é preciso cláusula trabalhista
   ou política interna de uso de equipamentos.
4. Transferência internacional: se o servidor ou o e-mail de alertas ficar fora
   do Brasil, usar as cláusulas-padrão da Resolução CD/ANPD nº 19/2024.
5. Prazo de comunicação de incidentes entre as partes (rascunho: 48 horas)
   para o cliente conseguir cumprir o prazo de 3 dias úteis da Resolução
   CD/ANPD nº 15/2024.
6. Encarregado (DPO): agentes de pequeno porte podem ser dispensados
   (Resolução CD/ANPD nº 2/2022), mas precisam manter um canal de contato.
7. Registro do software no INPI (opcional, ajuda a provar autoria) e marca
   "Berga Sentinel".
8. Licenças de terceiros: conferir que os termos não conflitam com
   [docs/THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Eliminação de um endpoint ou de um cliente

O expurgo automático nunca apaga o snapshot mais recente de cada endpoint. Para
um endpoint desativado ou um cliente que encerrou o contrato, o comando
`admin erase-endpoint` apaga todos os dados dele no servidor, inclusive o último
snapshot, as análises, as tarefas e o cadastro do agente, e registra a eliminação
num log de auditoria sem dados de inventário. Os backups anteriores saem pela
rotação. Detalhes em `docs/INSTALLATION_OPERATIONS.md`, seção "Apagar todos os
dados de um endpoint".

## O que o código garante e os textos citam

As descrições de coleta, retenção e segurança destes documentos dependem do
comportamento do código. Se o código mudar, revise os textos. Referências:

- grupos de coleta e o que cada um lê: `src/berga_sentinel/agent/policy.py`,
  `src/berga_sentinel/agent/collectors/queries.py`, `docs/SENTINEL_AGENT.md`;
- retenção (padrão 90 dias, de 7 a 3650) e alertas:
  `docs/INSTALLATION_OPERATIONS.md`, seção "Retenção de dados e alertas";
- eliminação de endpoint ou cliente (`erase_endpoints` em
  `src/berga_sentinel/backend/admin.py`) e backups com rotação de 30 dias:
  `docs/GUIA_INSTALACAO_SERVIDOR.md`, passos 11 e 13;
- mTLS, fila cifrada com DPAPI e identidade do agente:
  `docs/MTLS_LAB.md`, `docs/AGENT_WINDOWS_READINESS.md`;
- login dos operadores por OIDC: `docs/OIDC_GATEWAY.md`.
