# Aviso de Privacidade — Monitoramento de segurança dos computadores (modelo)

> Versão 1.7 (dezembro de 2026; 1.7 inclui o IP e a porta do aparelho nos alertas de rede; 1.6 inclui o programa e a versão que cada serviço anuncia, o título da página inicial e os dados públicos do certificado; 1.5 inclui o histórico de cada dispositivo da rede e das mudanças observadas; 1.4 inclui o tipo e o modelo que os aparelhos anunciam na rede; 1.1 inclui o envio da varredura de rede ao servidor; 1.2 inclui os controles de proteção do Windows; 1.3 inclui a regra de entrada do firewall, a contagem de contas locais e os antivírus registrados). Modelo revisado com base na legislação
> brasileira vigente em dezembro de 2026, **sem revisão de advogado** (veja
> [README.md](README.md)). A empresa cliente adapta e divulga este aviso aos
> usuários dos computadores **antes** de instalar o agente. Apague as linhas dos
> grupos de coleta que não estiverem ativados e os trechos entre colchetes que
> não se aplicarem.

## Quem é responsável

[RAZÃO SOCIAL DA EMPRESA], CNPJ [NÚMERO] ("Empresa"), é a controladora dos
dados descritos aqui.

Contato para assuntos de privacidade:
[Se a Empresa indicou encarregado: NOME COMPLETO DO ENCARREGADO (ou nome
empresarial e nome do responsável, se for pessoa jurídica), E-MAIL.]
[Se a Empresa é agente de pequeno porte dispensado de encarregado: CANAL DE
COMUNICAÇÃO, por exemplo e-mail de privacidade.]

A Empresa usa o software Berga Sentinel, licenciado por [RAZÃO SOCIAL DO
LICENCIANTE]. O servidor do Sentinel é operado pela própria Empresa.
[Se o fornecedor hospeda o servidor ou tem acesso para suporte: o fornecedor
trata os dados em nome da Empresa e só pode usá-los para prestar esse serviço.]

## O que fazemos e por quê

Instalamos nos computadores da Empresa um agente que verifica, a cada
[15 minutos], se as proteções básicas estão ligadas e envia um resumo técnico
para um servidor de segurança. O objetivo é encontrar computadores com
antivírus desligado, firewall desativado, atualizações atrasadas ou outras
falhas de configuração, e corrigi-las antes que causem um incidente.

O agente **só lê** configurações. Ele não executa comandos remotos, não muda
nada no computador e não permite que alguém veja a sua tela. O agente só é
instalado em computadores da Empresa [ou em computador pessoal cujo dono
concordou por escrito].

## O que é coletado

| Informação | Exemplo |
| --- | --- |
| Versão e edição do Windows | Windows 11 Pro, build 26100, 64 bits |
| Nome do computador e tempo ligado | NOTEBOOK-FINANCEIRO-03, 2 dias |
| Processador e memória | modelo do processador, 16 GB |
| Unidades de disco e espaço livre | C:, 512 GB, 200 GB livres |
| Adaptadores de rede físicos | nome e se está habilitado (sem endereço IP nem MAC) |
| Firewall e tipo de rede conectada | perfis ligados ou desligados; rede pública, privada ou de domínio |
| Antivírus Defender e UAC | ligado ou desligado, versão e data das assinaturas, proteção contra adulteração |
| Windows Update | serviço ativo, data da última atualização instalada, quantas atualizações faltam instalar, pausa e reinício pendente |
| Proteções do Windows | criptografia do disco do sistema (BitLocker), inicialização segura, Área de Trabalho Remota, contas internas Convidado e Administrador e SMBv1: só ligado ou desligado |
| Firewall, contas e antivírus | se o firewall bloqueia conexões de entrada; quantas contas locais estão ativas e quantas são administradoras (só o número, sem os nomes); nome e estado dos antivírus instalados (ex.: "Windows Defender: ligado, atualizado") |
| Serviços de segurança do Windows | se estão em execução |

Cada computador recebe um código aleatório; ele não é ligado ao seu CPF, e-mail
ou conta de usuário. Se o nome do computador incluir o seu nome, essa
informação pode identificar você.

[Se a Empresa usa o auditor de rede do Sentinel: periodicamente a equipe de TI
faz uma varredura autorizada da rede da Empresa, que registra endereço IP,
endereço MAC, fabricante da placa de rede, nome, portas abertas e o tipo e o
modelo que o aparelho anuncia na rede (por exemplo, "impressora HP LaserJet")
dos dispositivos conectados e, dos serviços que se apresentam sozinhos, o nome
e a versão do programa, o título da página inicial e os dados públicos do
certificado, inclusive celulares ligados ao Wi-Fi da Empresa. O
nome de um celular pode conter o nome do dono (por exemplo, "iPhone de Ana").
O nome vem do DNS da rede ou do nome que o próprio aparelho anuncia na rede
local (NetBIOS, mDNS, LLMNR, SSDP/UPnP ou WS-Discovery), perguntado
diretamente a ele ou ouvido nos anúncios que ele mesmo faz.
A varredura não acessa o conteúdo dos dispositivos, não tenta senhas e não
altera nada neles. Esses dados ficam no computador da equipe de TI, nos
relatórios internos e[, com o envio ao servidor ligado,] no servidor do
Sentinel da Empresa, visíveis só à equipe de TI autorizada no painel e
apagados pelo mesmo prazo de retenção abaixo (a varredura mais recente fica
até ser substituída). O servidor também guarda, para cada dispositivo, quando
ele foi visto pela primeira e pela última vez, e uma lista das mudanças
observadas (aparelho novo, voltou ou saiu da rede, troca de IP ou de nome,
porta aberta ou fechada); um dispositivo que não aparece mais é apagado pelo
mesmo prazo. Se a Empresa oferece Wi-Fi a visitantes, este aviso
também é mostrado a eles.]

## O que NÃO é coletado

Documentos e arquivos, e-mails, mensagens, sites visitados, cookies, senhas,
teclas digitadas, capturas de tela, câmera, microfone, localização, conta de
usuário do Windows, lista de programas instalados e endereços IP e MAC do
computador (pelo agente; a varredura de rede acima, se usada, registra IP e MAC
dos dispositivos da rede).

## Base legal

Tratamos esses dados com base no legítimo interesse da Empresa em proteger seus
equipamentos, sistemas e informações (art. 7º, IX, e art. 10 da LGPD), e para
cumprir o dever de adotar medidas de segurança (art. 46 da LGPD). A Empresa
registrou um teste de balanceamento que conclui que a coleta é limitada ao
mínimo necessário e não prejudica seus direitos. Não usamos o seu consentimento
como base, porque a coleta é necessária para a segurança de todos.

## Quem tem acesso e com quem compartilhamos

Somente pessoas autorizadas da equipe de TI e segurança da Empresa, com login
individual. Os dados não são vendidos nem usados para avaliar desempenho,
produtividade ou comportamento de pessoas.

Os alertas vão por [e-mail e/ou webhook] para a equipe de TI e contêm apenas o
código do computador, o nome e a severidade do problema e a data[; os alertas
da varredura de rede trazem também o IP e a porta do aparelho da rede].
[O provedor de e-mail PROVEDOR transporta esses alertas.]
[O fornecedor do Sentinel, quando hospeda o servidor ou presta suporte.]
Também podemos fornecer dados quando a lei, uma autoridade ou uma ordem
judicial exigir.

## Onde e como os dados ficam protegidos

O envio usa conexão cifrada com certificado individual para cada computador
(TLS mútuo). Se o servidor estiver fora do ar, o resumo fica numa fila cifrada
no próprio computador até ser entregue. O servidor fica em [LOCAL/PAÍS DO
SERVIDOR]. [Se algum dado sair do Brasil: os dados vão para PAÍS, com a
proteção exigida pelo art. 33 da LGPD.]

## Por quanto tempo

Os resumos são apagados automaticamente após [90] dias. O resumo mais recente
de cada computador fica guardado enquanto ele estiver em uso, e é apagado em
até [30] dias depois que o computador deixar de ser monitorado. Cópias de
segurança seguem o mesmo prazo, mais até [30] dias de rotação.

## Seus direitos

Você pode pedir confirmação de que tratamos seus dados, acesso, correção,
informações sobre compartilhamento e, quando aplicável, eliminação, anonimização
ou oposição ao tratamento (art. 18 da LGPD), pelo contato acima. Respondemos de
forma simplificada logo após o pedido, ou com uma declaração completa em até 15
dias (art. 19 da LGPD). Você também pode reclamar à Autoridade Nacional de
Proteção de Dados (ANPD), em https://www.gov.br/anpd.

## Mudanças

Se ativarmos novas coletas ou mudarmos este aviso, avisaremos antes por
[CANAL INTERNO].

Última atualização: [DATA].
