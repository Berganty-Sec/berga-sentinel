# Acordo de Tratamento de Dados Pessoais (Anexo à Licença) — Berga Sentinel

> Versão 1.7 (dezembro de 2026; 1.7 inclui o IP e a porta do aparelho nos alertas de rede; 1.6 inclui o programa e a versão que cada serviço anuncia, o título da página inicial e os dados públicos do certificado; 1.5 inclui o histórico de cada dispositivo da rede e das mudanças observadas; 1.4 inclui o tipo e o modelo que os aparelhos anunciam na rede; 1.1 inclui o envio da varredura de rede ao servidor; 1.2 inclui os controles de proteção do Windows; 1.3 inclui a regra de entrada do firewall, a contagem de contas locais e os antivírus registrados). Texto revisado com base na legislação
> brasileira vigente em dezembro de 2026, **sem revisão de advogado** (veja
> [README.md](README.md)). Aplica-se somente quando o Licenciante hospeda ou
> opera o servidor do Sentinel, ou acessa os dados do Cliente para suporte
> (por exemplo, acesso remoto ao servidor ou cópia do banco para diagnóstico).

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

1.3. O Operador responde solidariamente pelos danos a titulares quando
descumprir a LGPD ou as instruções lícitas do Controlador (art. 42, § 1º, I, da
LGPD).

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
| `defender`, `uac` | Estado do antivírus Defender, proteção em tempo real, versão e data das assinaturas, proteção contra adulteração, modo do Defender e UAC (com o nível de confirmação) | Não, isoladamente |
| `updates_service`, `updates_last`, `updates_pending` | Estado e tipo de início do Windows Update, data da última instalação, quantidade de atualizações já encontradas pelo Windows e não instaladas (sem os nomes), data da última busca e pausa | Não, isoladamente |
| `bitlocker`, `secure_boot`, `remote_desktop`, `reboot_pending`, `guest_account`, `smb1` | Se o disco do sistema está criptografado, se a inicialização segura, a Área de Trabalho Remota (e a autenticação NLA), as contas internas Convidado e Administrador e o SMBv1 estão ligados, e se há reinício pendente (só ligado/desligado, sem conteúdo de arquivos nem contas de usuários) | Não, isoladamente |
| `firewall_inbound`, `local_accounts`, `antivirus` | Se cada perfil do Firewall bloqueia ou aceita conexões de entrada sem regra; **quantas** contas locais estão ativas e quantas delas são administradoras (sem nomes, SIDs ou outros dados das contas); nome comercial e estado (ligado, atualizado) dos antivírus registrados na Central de Segurança do Windows | Não, isoladamente |
| `services` | Estado de serviços de segurança do Windows (lista fixa) | Não, isoladamente |

2.3. Além dos grupos, o servidor guarda: identificadores aleatórios do cliente
e do Endpoint (UUID), a impressão digital do certificado do agente, datas de
coleta e recebimento, análises e achados derivados, e o estado dos alertas.
Para os operadores do painel, guarda o emissor e o identificador (`sub`)
fornecidos pelo provedor de login, as permissões e sessões com prazo. Nome,
e-mail e senha dos operadores ficam no provedor de identidade (por exemplo,
Keycloak), não no banco do Sentinel. A configuração NGINX entregue com o
Software desliga o log de acesso; o log de erros do NGINX e os eventos do
provedor de identidade podem registrar endereço IP e horário das conexões.
No modelo hospedado, o Operador liga o log de acesso do painel e o guarda, em
sigilo e em ambiente controlado, por 6 meses, como pede o art. 15 da Lei nº
12.965/2014 (Marco Civil da Internet) a provedores de aplicação.

2.4. **Não são coletados:** documentos, arquivos pessoais, conteúdo de e-mails
ou mensagens, histórico de navegação, cookies, senhas, capturas de tela,
teclas digitadas, localização, número de série de discos, endereços IP e MAC
dos Endpoints pelo agente, contas de usuário do Windows nem lista de programas
instalados.
Dados pessoais sensíveis (art. 5º, II, da LGPD) não são tratados.

2.5. O auditor de rede, quando usado, registra IP, MAC, fabricante, nome,
portas abertas e o tipo e o modelo anunciados pelos dispositivos da rede auditada, inclusive celulares e
dispositivos de visitantes. O nome vem do DNS reverso ou do nome que o próprio
dispositivo anuncia na rede local (NetBIOS, mDNS, LLMNR, SSDP/UPnP ou
WS-Discovery), só em redes privadas e sem
login. Esses dados ficam no computador do auditor e nos
relatórios entregues ao Cliente. Se o Cliente ligar o envio ao servidor, cada
varredura concluída também é enviada ao servidor pela identidade mTLS do agente
instalado no computador do auditor e mostrada na aba "Rede" do painel. O
servidor só aceita redes privadas (RFC 1918) e não guarda conteúdo nem
credenciais. Das respostas dos serviços guarda só um resumo: o programa e a
versão que o serviço anuncia sozinho (por exemplo, "OpenSSH 8.9"), o título da
página inicial, os dados públicos do certificado TLS (titular, emissor,
validade) e se a Área de Trabalho Remota exige NLA, mais a confiança da
identificação e os fatos observados que a sustentam. O Cliente garante que tem autorização para varrer a
rede (art. 154-A do Código Penal) e que informou os usuários e visitantes.

## 3. Finalidade

Inventário e avaliação da postura de segurança dos Endpoints do Cliente,
geração de análises e alertas, e suporte técnico. Qualquer outro uso é vedado.

## 4. Segurança e registro (arts. 37 e 46 da LGPD)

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
h) dever de sigilo para todas as pessoas autorizadas;
i) registro das operações de tratamento que realiza em nome do Controlador
   (art. 37 da LGPD), disponível ao Controlador quando pedido.

## 5. Retenção e eliminação

5.1. Os snapshots, análises e tarefas são eliminados automaticamente após
[90] dias contados do recebimento (configurável de 7 a 3650 dias pelo Cliente).
O snapshot mais recente de cada Endpoint é mantido enquanto o Endpoint estiver
ativo, para o painel mostrar o estado atual. Quando um Endpoint é desativado ou
o Cliente pede a eliminação, o Operador elimina todos os dados desse Endpoint,
inclusive o último snapshot, em até [30] dias. As varreduras de rede seguem o
mesmo prazo, guardando a mais recente de cada Cliente e no máximo 100 por
Cliente; elas são eliminadas junto com o Endpoint que as enviou. O histórico
de cada dispositivo da rede (primeira e última vez visto, IPs e nomes
recentes, portas) e a lista de mudanças observadas seguem o mesmo prazo,
contado da última vez que o dispositivo foi visto ou da data da mudança, e
são eliminados junto com o Endpoint que enviou as varreduras.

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

7.1. Se algum dado for armazenado ou acessado fora do Brasil, o Operador só
transfere com um mecanismo do art. 33 da LGPD:

a) para países da União Europeia e do Espaço Econômico Europeu, a decisão de
   adequação da Resolução CD/ANPD nº 32/2026;
b) para os demais países, as cláusulas-padrão contratuais do Anexo II da
   Resolução CD/ANPD nº 19/2024, adotadas por inteiro e sem alteração, ou outro
   mecanismo reconhecido pela ANPD.

7.2. O local de cada suboperador consta da tabela do item 6.1.

## 8. Incidentes de segurança

8.1. O Operador comunica ao Cliente, em até [48 horas] após tomar conhecimento,
qualquer incidente que possa afetar os dados, com: natureza do incidente,
dados e titulares possivelmente afetados, medidas tomadas e contato
responsável.

8.2. Cabe ao Cliente, como controlador, avaliar o risco, registrar o incidente
e comunicar à ANPD e aos titulares quando houver risco ou dano relevante, em
até 3 dias úteis (Resolução CD/ANPD nº 15/2024, arts. 6º e 9º; prazo em dobro
para agente de pequeno porte, art. 14 da Resolução CD/ANPD nº 2/2022). O
Operador colabora com as informações necessárias e com as complementações
pedidas, e guarda o próprio registro do incidente por pelo menos 5 anos.

## 9. Direitos dos titulares e cooperação

O Operador encaminha ao Cliente, em até [5] dias úteis, qualquer pedido de
titular recebido diretamente, e ajuda o Cliente a atendê-lo (acesso, correção,
eliminação, informação), sem responder sozinho ao titular, salvo instrução.
O Controlador tem até 15 dias para a declaração completa ao titular (art. 19,
II, da LGPD; prazo em dobro para agente de pequeno porte), por isso o Operador
entrega o que lhe for pedido em até [5] dias úteis.
O Operador também fornece informações para relatórios de impacto e
fiscalizações da ANPD relativos ao serviço.

## 10. Auditoria

O Cliente pode, uma vez por ano e com [30] dias de aviso, pedir evidências do
cumprimento deste Acordo (relatórios, políticas, resultados de testes). Uma
auditoria presencial é feita em horário comercial, às custas do Cliente, salvo
se encontrar descumprimento relevante.

## 11. Vigência

Este Acordo vale enquanto o Operador tratar dados do Cliente e, depois disso,
até a devolução ou eliminação do item 5.3. Os deveres de sigilo continuam
valendo depois do término.

## 12. Contato

Canal de privacidade do Operador: [NOME OU FUNÇÃO], [E-MAIL DE PRIVACIDADE].
(Para o operador, indicar encarregado é facultativo, art. 6º da Resolução
CD/ANPD nº 18/2024.)

[LOCAL], [DATA].

_________________________ Operador

_________________________ Controlador
