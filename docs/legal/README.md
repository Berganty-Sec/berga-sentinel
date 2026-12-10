# Documentos legais do Berga Sentinel

> **Situação: versão 1.1, revisada sem advogado.** A 1.1 (09/12/2026) cobre o
> envio opcional da varredura do auditor de rede ao servidor. Em dezembro de 2026 o dono do
> projeto decidiu não contratar advogado. Os textos foram revisados pelo Claude
> (assistente de IA) contra a legislação e as normas da ANPD vigentes em
> 09/12/2026, listadas abaixo, e contra o que o código faz na versão 0.2.0rc1.
> Isso **não é parecer jurídico nem garantia de validade**: os riscos que
> continuam estão na seção "Riscos residuais". Revise os textos quando a lei, as
> normas da ANPD ou o código mudarem.

| Documento | Para quem | Quando usar |
| --- | --- | --- |
| [LICENCA_DE_USO.md](LICENCA_DE_USO.md) | Empresa cliente | Contrato de licença de uso (EULA) do software, proprietário |
| [ACORDO_DE_TRATAMENTO_DE_DADOS.md](ACORDO_DE_TRATAMENTO_DE_DADOS.md) | Empresa cliente | Anexo à licença quando o fornecedor hospeda o servidor ou acessa os dados para suporte (o fornecedor age como operador na LGPD) |
| [AVISO_DE_PRIVACIDADE.md](AVISO_DE_PRIVACIDADE.md) | Funcionários e usuários dos computadores monitorados | Modelo que o cliente adapta e divulga antes de instalar o agente |
| [TESTE_DE_LEGITIMO_INTERESSE.md](TESTE_DE_LEGITIMO_INTERESSE.md) | Empresa cliente | Modelo do teste de balanceamento que o cliente preenche e guarda |

## Como os papéis da LGPD se encaixam

- **Cliente (empresa que instala o agente):** controlador. Decide quais
  computadores monitorar, quais grupos de coleta ligar e por quanto tempo
  guardar os dados. Precisa informar os funcionários antes, ter base legal
  (recomendado: legítimo interesse com o teste registrado) e atender os
  titulares.
- **Fornecedor do Sentinel:** licenciante. Na oferta atual o cliente instala o
  servidor na própria infraestrutura e o fornecedor não opera servidor de
  cliente: o fornecedor não trata dados e o acordo de tratamento só é assinado
  se o suporte precisar acessar o servidor ou uma cópia do banco. Se um dia o
  fornecedor hospedar, ele passa a ser operador e o acordo vale por inteiro.

## Decisões tomadas na revisão

1. **Contratação:** assinatura (inclusive eletrônica sem ICP-Brasil, MP
   2.200-2/2001, art. 10, § 2º) ou aceite eletrônico registrado antes da
   instalação. Preço, reajuste e suporte ficam no Pedido de Compra.
2. **Lei do Software (Lei 9.609/1998):** o contrato agora declara o prazo de
   validade técnica de cada versão (art. 7º) e garante correções durante esse
   prazo mesmo sem suporte pago (art. 8º). A licença deixou de ser "revogável"
   à vontade do licenciante; só termina nos casos do contrato.
3. **Limite de responsabilidade:** mantido (12 meses de pagamento), em destaque,
   sem valer para dolo, culpa grave, sigilo, propriedade intelectual e danos a
   titulares (art. 42 da LGPD). Entre empresas, o Código Civil presume contrato
   paritário (art. 421-A); se o cliente for tratado como consumidor, o limite só
   vale como admite o art. 51, I, do CDC.
4. **Base legal do cliente:** legítimo interesse (arts. 7º, IX, e 10 da LGPD) e
   dever de segurança (art. 46), com teste de balanceamento nas três fases do
   guia da ANPD de fevereiro de 2024. Não usar consentimento de empregado.
5. **Monitoramento de empregados:** a Justiça do Trabalho aceita o controle de
   equipamento corporativo pelo empregador com ciência prévia; o agente lê só
   estado técnico, sem conteúdo. O contrato limita a instalação a equipamentos
   do cliente, e equipamento pessoal só com concordância por escrito.
6. **Encarregado:** o operador não é obrigado a indicar (Resolução CD/ANPD
   18/2024, art. 6º). O cliente, se indicar, divulga nome completo (art. 9º);
   agente de pequeno porte pode não indicar, mas mantém um canal (Resolução
   CD/ANPD 2/2022, art. 11).
7. **Incidentes:** operador avisa o cliente em 48 horas; o cliente comunica a
   ANPD e os titulares em 3 dias úteis quando houver risco ou dano relevante
   (Resolução CD/ANPD 15/2024, arts. 5º, 6º e 9º; em dobro para pequeno porte)
   e guarda o registro por 5 anos (art. 10).
8. **Transferência internacional:** UE e EEE pela adequação da Resolução
   CD/ANPD 32/2026; outros países com as cláusulas-padrão da Resolução CD/ANPD
   19/2024 sem alteração.
9. **Marco Civil da Internet:** sem efeito na oferta atual. Se o fornecedor
   hospedar o painel, liga o log de acesso e o guarda por 6 meses (art. 15 da
   Lei 12.965/2014); a configuração NGINX entregue desliga esse log.
10. **Foro:** precisa ter relação com o domicílio de uma das partes (art. 63,
    § 1º, do CPC, Lei 14.879/2024).
11. **Auditor de rede:** varredura só de rede autorizada (art. 154-A do Código
    Penal); o aviso de privacidade tem um trecho opcional porque o auditor
    registra IP, MAC e nome de dispositivos, inclusive celulares no Wi-Fi (o
    nome vem do DNS reverso ou do que o aparelho anuncia por NetBIOS ou mDNS,
    perguntado só a ele e só em rede privada). Desde a
    1.1 o cliente pode ligar o envio da varredura ao servidor (`[server]` no
    `berga-sentinel.toml`): IP e MAC passam a ficar no servidor, com a mesma
    retenção e a mesma permissão de inventário no painel. MAC e nome de
    dispositivo de pessoa identificável são dados pessoais (art. 5º, I, da
    LGPD); a base continua o legítimo interesse em segurança de rede, com aviso
    a usuários e visitantes do Wi-Fi e o teste de balanceamento preenchido.

## Riscos residuais

- Sem advogado, ninguém responde profissionalmente por estes textos. Um juiz
  pode interpretar cláusulas de adesão a favor do cliente (Código Civil, art.
  423) e anular renúncia a direito do negócio (art. 424).
- Cliente pequeno pode ser tratado como consumidor (teoria finalista mitigada
  do STJ); então o limite de responsabilidade pode não valer.
- A Justiça do Trabalho decide caso a caso; um cliente que use o Sentinel para
  vigiar pessoas, ou instale sem aviso, responde por isso, e o fornecedor pode
  ser chamado ao processo.
- O nome do computador pode identificar uma pessoa. O grupo `hostname` é
  opcional; recomende nomes sem nome de pessoa.
- Os prazos entre colchetes (90 dias de garantia, 12 meses de validade técnica,
  30 dias de eliminação) são compromissos: só preencha o que conseguir cumprir.
- Tributos, nota fiscal e registro no INPI (opcional, ajuda a provar autoria)
  e da marca "Berga Sentinel" não foram tratados aqui.

## Eliminação dos dados de um endpoint desativado

O expurgo automático nunca apaga o snapshot mais recente de cada endpoint. Para
cumprir a eliminação em até 30 dias prometida nos textos, use o comando
`admin erase-endpoint` (desde o PR #17): ele apaga todos os dados de um endpoint
desativado no servidor, inclusive o último snapshot, as projeções, as análises,
as tarefas e o cadastro do agente, reconstrói o banco para não deixar restos e
registra a eliminação num log de auditoria sem dados de inventário. Com
`--all-endpoints`, faz o mesmo para todos os endpoints de um cliente no fim do
contrato. Os backups anteriores saem pela rotação de 30 dias. Detalhes em
`docs/INSTALLATION_OPERATIONS.md`, seção "Apagar todos os dados de um endpoint",
e em `docs/GUIA_INSTALACAO_SERVIDOR.md`, passo 13.

## Campos a preencher

Todos os documentos usam marcadores entre colchetes, por exemplo
`[RAZÃO SOCIAL DO LICENCIANTE]`, `[CNPJ]`, `[E-MAIL DE PRIVACIDADE]`,
`[CIDADE/UF DA SEDE DO LICENCIANTE OU DO CLIENTE]`. Nenhum dado pessoal do
autor foi colocado nos textos de propósito.

## Fontes consultadas (09/12/2026)

- Lei 13.709/2018 (LGPD): arts. 5º, 7º, 9º, 10, 18, 19, 33, 37, 39, 41, 42, 46.
- Resoluções CD/ANPD 2/2022 (pequeno porte), 15/2024 (incidentes), 18/2024
  (encarregado), 19/2024 (transferência internacional), 32/2026 (adequação da
  UE); Guia Orientativo sobre Legítimo Interesse (ANPD, 2024).
- Lei 9.609/1998 (software), arts. 6º a 10.
- Lei 8.078/1990 (CDC), arts. 2º, 25, 51, I, e 54, §§ 3º e 4º.
- Código Civil, arts. 421-A, 423 e 424; Código de Processo Civil, art. 63
  (Lei 14.879/2024); Código Penal, art. 154-A; MP 2.200-2/2001, art. 10.
- Lei 12.965/2014 (Marco Civil da Internet), art. 15.

## O que o código garante e os textos citam

As descrições de coleta, retenção e segurança destes documentos dependem do
comportamento do código. Se o código mudar, revise os textos. Referências:

- grupos de coleta e o que cada um lê: `src/berga_sentinel/agent/policy.py`,
  `src/berga_sentinel/agent/collectors/queries.py`, `docs/SENTINEL_AGENT.md`;
- conteúdo dos alertas (identificadores, regra, título, severidade e datas,
  nunca inventário): `src/berga_sentinel/backend/admin.py`, `collect_alerts`;
- log de acesso desligado: `deploy/nginx-sentinel.conf.template`;
- retenção (padrão 90 dias, de 7 a 3650) e alertas:
  `docs/INSTALLATION_OPERATIONS.md`, seção "Retenção de dados e alertas";
- eliminação de endpoint ou cliente (`erase_endpoints` em
  `src/berga_sentinel/backend/admin.py`) e backups com rotação de 30 dias:
  `docs/GUIA_INSTALACAO_SERVIDOR.md`, passos 11 e 13;
- mTLS, fila cifrada com DPAPI e identidade do agente:
  `docs/MTLS_LAB.md`, `docs/AGENT_WINDOWS_READINESS.md`;
- login dos operadores por OIDC: `docs/OIDC_GATEWAY.md`.
