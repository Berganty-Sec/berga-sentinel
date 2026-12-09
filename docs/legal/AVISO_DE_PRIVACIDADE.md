# Aviso de Privacidade — Monitoramento de segurança dos computadores (modelo)

> **RASCUNHO para revisão jurídica. Não usar sem revisão de advogado.**
> Versão do rascunho: 0.1 (dezembro de 2026). Modelo para a empresa cliente
> adaptar e divulgar aos usuários dos computadores monitorados. Apague as
> linhas dos grupos de coleta que não estiverem ativados.

## Quem é responsável

[RAZÃO SOCIAL DA EMPRESA], CNPJ [NÚMERO] ("Empresa"), é a controladora dos
dados descritos aqui. Contato para assuntos de privacidade: [NOME OU FUNÇÃO DO
ENCARREGADO], [E-MAIL DE PRIVACIDADE].

A Empresa usa o software Berga Sentinel, fornecido por [RAZÃO SOCIAL DO
LICENCIANTE]. [Se hospedado pelo fornecedor: o fornecedor opera o servidor em
nome da Empresa e só pode usar os dados para prestar esse serviço.]

## O que fazemos e por quê

Instalamos nos computadores da Empresa um agente que verifica, a cada
[15 minutos], se as proteções básicas estão ligadas e envia um resumo técnico
para um servidor de segurança. O objetivo é encontrar computadores com
antivírus desligado, firewall desativado, atualizações atrasadas ou outras
falhas de configuração, e corrigi-las antes que causem um incidente.

O agente **só lê** configurações. Ele não executa comandos remotos, não muda
nada no computador e não permite que alguém veja a sua tela.

## O que é coletado

| Informação | Exemplo |
| --- | --- |
| Versão e edição do Windows | Windows 11 Pro, build 26100, 64 bits |
| Nome do computador e tempo ligado | NOTEBOOK-FINANCEIRO-03, 2 dias |
| Processador e memória | modelo do processador, 16 GB |
| Unidades de disco e espaço livre | C:, 512 GB, 200 GB livres |
| Adaptadores de rede físicos | nome e se está habilitado (sem endereço IP nem MAC) |
| Firewall e tipo de rede conectada | perfis ligados ou desligados; rede pública, privada ou de domínio |
| Antivírus Defender e UAC | ligado ou desligado, versão das assinaturas |
| Windows Update | serviço ativo e data da última atualização instalada |
| Serviços de segurança do Windows | se estão em execução |

Cada computador recebe um código aleatório; ele não é ligado ao seu CPF, e-mail
ou conta de usuário. Se o nome do computador incluir o seu nome, essa
informação pode identificar você.

## O que NÃO é coletado

Documentos e arquivos, e-mails, mensagens, sites visitados, cookies, senhas,
teclas digitadas, capturas de tela, câmera, microfone, localização, conta de
usuário do Windows, lista de programas instalados e endereços IP e MAC do
computador.

## Base legal

[A revisar pelo advogado da Empresa. Sugestão: legítimo interesse da Empresa
em proteger seus equipamentos e informações (art. 7º, IX, da LGPD), e o dever
de adotar medidas de segurança (art. 46 da LGPD). O tratamento é limitado ao
mínimo necessário.]

## Quem tem acesso

Somente pessoas autorizadas da equipe de TI e segurança da Empresa
[e o fornecedor, quando hospeda o servidor], com login individual. Os dados não
são vendidos nem usados para avaliar desempenho de pessoas.
[Os alertas são enviados por e-mail e/ou webhook à equipe de TI e contêm apenas
o código do computador, a regra, a severidade e a data.]

## Onde e como os dados ficam protegidos

O envio usa conexão cifrada com certificado individual para cada computador
(TLS mútuo). Se o servidor estiver fora do ar, o resumo fica numa fila cifrada
no próprio computador até ser entregue. O servidor fica em [LOCAL/PAÍS DO
SERVIDOR].

## Por quanto tempo

Os resumos são apagados automaticamente após [90] dias. O resumo mais recente
de cada computador fica guardado enquanto ele estiver em uso, e é apagado em
até [30] dias depois que o computador deixar de ser monitorado. Cópias de
segurança seguem o mesmo prazo.

## Seus direitos

Você pode pedir confirmação de que tratamos seus dados, acesso, correção,
informações sobre compartilhamento e, quando aplicável, eliminação ou oposição
(art. 18 da LGPD), pelo contato [E-MAIL DE PRIVACIDADE]. Também pode
reclamar à Autoridade Nacional de Proteção de Dados (ANPD).

## Mudanças

Se ativarmos novas coletas ou mudarmos este aviso, avisaremos antes por
[CANAL INTERNO].

Última atualização: [DATA].
