# Acordo de Tratamento de Dados Pessoais (Anexo à Licença) — Berga Sentinel

> **RASCUNHO para revisão jurídica. Não usar sem revisão de advogado.**
> Versão do rascunho: 0.1 (dezembro de 2026). Aplica-se somente quando o
> Licenciante hospeda ou opera o servidor do Sentinel, ou acessa os dados do
> Cliente para suporte.

Este Acordo complementa o Contrato de Licença de Uso entre
[RAZÃO SOCIAL DO LICENCIANTE] ("Operador") e o Cliente ("Controlador"), nos
termos da Lei nº 13.709/2018 (LGPD).

## 1. Papéis

1.1. O Cliente é o **controlador**: decide quais computadores monitorar, quais
grupos de coleta ativar, quem acessa o painel, o prazo de retenção e os canais
de alerta.

1.2. O Licenciante é o **operador**: trata os dados somente para prestar o
serviço contratado e segundo as instruções documentadas do Cliente (art. 39 da
LGPD). A configuração do Sentinel feita ou aprovada pelo Cliente é considerada
instrução documentada.

## 2. Dados tratados

2.1. Titulares: usuários dos computadores monitorados (funcionários,
prestadores e outras pessoas que usam os Endpoints) e operadores do painel.

2.2. Categorias de dados, conforme os grupos ativados pelo Cliente:

| Grupo | O que é coletado | Pode identificar pessoa? |
| --- | --- | --- |
| `identity` | Edição, versão, build e arquitetura do Windows | Não, isoladamente |
| `hostname` | Nome do computador e tempo ligado (uptime) | Sim, se o nome do computador tiver nome de pessoa |
| `cpu`, `ram` | Modelo do processador e memória total | Não, isoladamente |
| `disks` | Letras de unidades fixas e espaço total, livre e usado | Não, isoladamente |
| `interfaces` | Nome, descrição e estado dos adaptadores físicos de rede (sem IP e sem MAC) | Não, isoladamente |
| `firewall`, `active_profiles` | Estado dos perfis do Firewall e categorias das redes conectadas | Não, isoladamente |
| `defender`, `uac` | Estado do antivírus Defender, proteção em tempo real, versão de assinaturas e UAC | Não, isoladamente |
| `updates_service`, `updates_last` | Estado do Windows Update e data da última instalação | Não, isoladamente |
| `services` | Estado de serviços de segurança do Windows (lista fixa) | Não, isoladamente |

2.3. Além dos grupos, o servidor guarda: identificadores aleatórios do cliente
e do Endpoint (UUID), a impressão digital do certificado do agente, datas de
coleta e recebimento, análises e achados derivados, e o estado dos alertas.
Para os operadores do painel, guarda o emissor e o identificador (`sub`)
fornecidos pelo provedor de login, as permissões e sessões com prazo. Nome,
e-mail e senha dos operadores ficam no provedor de identidade (por exemplo,
Keycloak), não no banco do Sentinel. O servidor web registra endereço IP e
horário das conexões em logs técnicos.

2.4. **Não são coletados:** documentos, arquivos pessoais, conteúdo de e-mails
ou mensagens, histórico de navegação, cookies, senhas, capturas de tela,
teclas digitadas, localização, número de série de discos, endereços IP e MAC
dos Endpoints, contas de usuário do Windows nem lista de programas instalados.
Dados pessoais sensíveis (art. 5º, II, da LGPD) não são tratados.

2.5. O auditor de rede, quando usado, registra IP, MAC, fabricante, nome e
portas abertas dos dispositivos da rede auditada. Esses dados ficam no
computador do auditor e nos relatórios entregues ao Cliente, não no servidor.

## 3. Finalidade

Inventário e avaliação da postura de segurança dos Endpoints do Cliente,
geração de análises e alertas, e suporte técnico. Qualquer outro uso é vedado.

## 4. Segurança (art. 46 da LGPD)

O Operador mantém, no mínimo:

a) comunicação agente→servidor com TLS mútuo (mTLS) e certificado por Endpoint,
   emitido por autoridade certificadora cuja chave raiz fica fora de linha;
b) fila local do agente cifrada (DPAPI do Windows) e removida após confirmação;
c) acesso ao painel apenas por login OIDC, com permissões por cliente e sessões
   com prazo;
d) separação entre clientes por identificador de cliente em todas as consultas;
e) backups cifrados fora do servidor, com o mesmo prazo de retenção;
f) atualizações de segurança do sistema operacional e do Software;
g) acesso administrativo ao servidor restrito, com autenticação forte e
   registro de acesso;
h) dever de sigilo para todas as pessoas autorizadas.

## 5. Retenção e eliminação

5.1. Os snapshots, análises e tarefas são eliminados automaticamente após
[90] dias contados do recebimento (configurável de 7 a 3650 dias pelo Cliente).
O snapshot mais recente de cada Endpoint é mantido, para o painel mostrar o
estado atual; quando um Endpoint é desativado ou o Cliente pede a eliminação,
o Operador remove também esse último snapshot em até [30] dias.

5.2. Backups seguem o mesmo prazo, mais no máximo [30] dias de rotação.

5.3. No término do Contrato, o Operador devolve ou elimina os dados, à escolha
do Cliente, em até [30] dias, e confirma a eliminação por escrito, salvo
obrigação legal de guarda.

## 6. Suboperadores

6.1. O Cliente autoriza os suboperadores listados abaixo. O Operador avisa com
[30] dias de antecedência sobre inclusões ou trocas; o Cliente pode se opor por
motivo razoável e, sem acordo, rescindir sem multa.

| Suboperador | Serviço | Local dos dados |
| --- | --- | --- |
| [PROVEDOR DE HOSPEDAGEM] | Servidor do Sentinel | [PAÍS] |
| [PROVEDOR DE E-MAIL] | Envio de alertas | [PAÍS] |

6.2. O Operador impõe aos suboperadores obrigações de proteção equivalentes e
responde por eles perante o Cliente.

## 7. Transferência internacional

Se algum dado for armazenado ou acessado fora do Brasil, as partes usam as
cláusulas-padrão contratuais da Resolução CD/ANPD nº 19/2024 ou outro mecanismo
do art. 33 da LGPD.

## 8. Incidentes de segurança

8.1. O Operador comunica ao Cliente, em até [48 horas] após tomar conhecimento,
qualquer incidente que possa afetar os dados, com: natureza do incidente,
dados e titulares possivelmente afetados, medidas tomadas e contato
responsável.

8.2. Cabe ao Cliente, como controlador, avaliar e comunicar à ANPD e aos
titulares quando exigido (Resolução CD/ANPD nº 15/2024). O Operador colabora
com as informações necessárias.

## 9. Direitos dos titulares e cooperação

O Operador encaminha ao Cliente, em até [5] dias úteis, qualquer pedido de
titular recebido diretamente, e ajuda o Cliente a atendê-lo (acesso, correção,
eliminação, informação), sem responder sozinho ao titular, salvo instrução.
O Operador também fornece informações para relatórios de impacto e
fiscalizações da ANPD relativos ao serviço.

## 10. Auditoria

O Cliente pode, uma vez por ano e com [30] dias de aviso, pedir evidências do
cumprimento deste Acordo (relatórios, políticas, resultados de testes). Uma
auditoria presencial é feita em horário comercial, às custas do Cliente, salvo
se encontrar descumprimento relevante.

## 11. Contato

Encarregado ou canal de privacidade do Operador: [NOME OU FUNÇÃO],
[E-MAIL DE PRIVACIDADE].

[LOCAL], [DATA].

_________________________ Operador

_________________________ Controlador
