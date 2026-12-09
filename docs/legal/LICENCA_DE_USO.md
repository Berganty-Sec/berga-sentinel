# Contrato de Licença de Uso de Software — Berga Sentinel

> Versão 1.0 (dezembro de 2026). Texto revisado com base na legislação
> brasileira vigente em dezembro de 2026, **sem revisão de advogado** (veja
> [README.md](README.md)). Campos entre colchetes devem ser preenchidos.

**LICENCIANTE:** [RAZÃO SOCIAL OU NOME DO LICENCIANTE], inscrito no [CNPJ/CPF]
sob nº [NÚMERO], com sede em [ENDEREÇO], doravante "Licenciante".

**LICENCIADO:** a pessoa jurídica identificada no Pedido de Compra, na proposta
comercial aceita ou no formulário de contratação, doravante "Cliente".

O Cliente aceita este Contrato por assinatura (física ou eletrônica, inclusive
sem certificado ICP-Brasil, conforme o art. 10, § 2º, da MP nº 2.200-2/2001) ou
por aceite eletrônico registrado antes da instalação. Quem aceita em nome do
Cliente declara ter poderes para isso.

## 1. Definições

1.1. **Software:** o Berga Sentinel, composto pelo auditor de rede para Windows,
pelo agente de endpoint para Windows, pelo servidor (backend, worker, gateway de
login e painel web) para Ubuntu, instaladores, pacotes, atualizações, correções
e a documentação que os acompanha.

1.2. **Endpoint:** cada computador em que o agente do Software estiver instalado
e registrado no servidor.

1.3. **Pedido de Compra:** documento que define a quantidade de Endpoints, o
prazo, o preço, o modelo de hospedagem e o nível de suporte contratados.

1.4. **Dados do Cliente:** todas as informações coletadas pelo Software nos
ambientes do Cliente, incluindo inventário, configurações de segurança,
análises, alertas e identificadores.

1.5. **Prazo de validade técnica:** período em que uma versão do Software recebe
correções, definido no item 6.1 (art. 7º da Lei nº 9.609/1998).

## 2. Objeto e concessão da licença

2.1. O Licenciante concede ao Cliente, durante o prazo contratado, uma licença
de uso **não exclusiva, intransferível e não sublicenciável**, limitada à
quantidade de Endpoints do Pedido de Compra, para uso exclusivo em atividades
internas do Cliente de inventário e auditoria de segurança dos seus próprios
equipamentos ou de equipamentos que ele esteja autorizado por escrito a
auditar. A licença só termina nos casos do item 11.

2.2. Este Contrato é uma licença de uso, nos termos da Lei nº 9.609/1998 (Lei do
Software). Não há venda nem cessão de direitos. Todos os direitos de propriedade
intelectual sobre o Software, sua marca, código-fonte, documentação e melhorias
continuam do Licenciante.

2.3. Componentes de terceiros distribuídos com o Software seguem as próprias
licenças, listadas em `docs/THIRD_PARTY_NOTICES.md`. Nada neste Contrato
restringe direitos que essas licenças garantem.

## 3. Restrições

3.1. O Cliente não pode, nem permitir que terceiros:

a) copiar o Software além do necessário para instalação, cópia de salvaguarda e
   recuperação (art. 6º, I, da Lei nº 9.609/1998);
b) descompilar, fazer engenharia reversa ou tentar obter o código-fonte, salvo
   quando a lei permitir expressamente;
c) alugar, revender, sublicenciar ou oferecer o Software como serviço a
   terceiros sem autorização por escrito;
d) remover avisos de autoria, marca ou licença;
e) usar o Software para auditar redes, computadores ou pessoas sem autorização
   do responsável (o acesso indevido a dispositivo alheio é crime, art. 154-A
   do Código Penal), ou para fins ilícitos, de vigilância abusiva ou de
   monitoramento de conteúdo pessoal;
f) contornar limites técnicos de licença, de coleta ou de segurança do Software;
g) instalar o agente em mais Endpoints do que os contratados.

3.2. O Software foi projetado para ser somente leitura: o agente não executa
comandos remotos, não altera configurações e não coleta documentos, arquivos
pessoais, histórico de navegação, senhas ou conteúdo de comunicações. O Cliente
não deve modificar o Software para mudar esse comportamento.

## 4. Obrigações do Cliente

4.1. Escolher e configurar os grupos de coleta do agente, o prazo de retenção e
os canais de alerta de acordo com a sua necessidade e com a lei.

4.2. Como controlador dos dados pessoais (Lei nº 13.709/2018, LGPD), ter base
legal para o tratamento, informar os usuários dos Endpoints antes de instalar o
agente (o modelo `AVISO_DE_PRIVACIDADE.md` pode ser adaptado) e atender aos
titulares. Quando usar o legítimo interesse, registrar o teste de
balanceamento (modelo em `TESTE_DE_LEGITIMO_INTERESSE.md`).

4.3. Instalar o agente somente em equipamentos de propriedade do Cliente ou sob
sua gestão. Em equipamento pessoal de empregado ou prestador, só com
concordância prévia e por escrito do dono do equipamento.

4.4. Manter seguros o servidor, quando hospedado pelo Cliente, a autoridade
certificadora usada no registro dos agentes e as contas de operador do painel.

4.5. Manter informações de contato atualizadas e comunicar ao Licenciante,
em até 48 horas, qualquer suspeita de uso não autorizado do Software.

## 5. Hospedagem e dados

5.1. O Pedido de Compra indica um dos modelos:

a) **Instalação pelo Cliente:** o servidor roda na infraestrutura do Cliente; o
   Licenciante não recebe nem acessa Dados do Cliente. Se o Cliente der acesso
   aos Dados do Cliente para suporte, esse acesso segue o
   `ACORDO_DE_TRATAMENTO_DE_DADOS.md`, que passa a fazer parte deste Contrato.
b) **Hospedado pelo Licenciante:** o Licenciante opera o servidor em nome do
   Cliente e trata os Dados do Cliente como operador, nos termos do
   `ACORDO_DE_TRATAMENTO_DE_DADOS.md`, que passa a fazer parte deste Contrato.

5.2. Os Dados do Cliente pertencem ao Cliente. O Licenciante só os usa para
prestar o serviço contratado, não os vende e não os usa para treinar modelos ou
para outros clientes.

5.3. O Software não envia dados ao Licenciante por conta própria: não há
telemetria. O controle da quantidade de Endpoints é feito pelo item 12.

5.4. Ao fim do Contrato, no modelo hospedado, o Licenciante disponibiliza uma
exportação dos Dados do Cliente por [30] dias e depois os elimina, inclusive
dos backups, no prazo do Acordo de Tratamento de Dados.

## 6. Validade técnica, correções e suporte

6.1. O prazo de validade técnica de cada versão do Software é de [12] meses
contados da sua publicação ou até [6] meses depois da publicação da versão
seguinte, o que terminar por último. A versão e a data de publicação constam
das notas de versão (`CHANGELOG.md`) entregues com o Software.

6.2. Durante o prazo de validade técnica, mesmo sem suporte contratado, o
Licenciante disponibiliza correções de defeitos e de segurança e responde a
relatos de defeito enviados para [E-MAIL DE SUPORTE] (art. 8º da Lei nº
9.609/1998). O suporte contratado (atendimento, ajuda na instalação, horários e
prazos de resposta) é prestado conforme o Pedido de Compra.

6.3. O Cliente deve instalar as correções em prazo razoável. Defeitos já
corrigidos em versão disponibilizada não são de responsabilidade do Licenciante
enquanto o Cliente não a instalar.

6.4. O instalador para Windows é assinado digitalmente. Enquanto o Licenciante
não usar um certificado de confiança pública, a assinatura usa a autoridade
própria do Sentinel e o Cliente precisa instalar a raiz fornecida para que o
Windows a reconheça (ver `docs/CODE_SIGNING.md`).

## 7. Preço e pagamento

7.1. Preço, forma de pagamento, reajuste e tributos ficam no Pedido de Compra.

7.2. O atraso superior a [30] dias permite ao Licenciante suspender a licença
e o serviço hospedado, após aviso por escrito com [10] dias de antecedência.

## 8. Garantias

8.1. O Licenciante garante, por [90] dias contados da entrega, que o Software
funciona substancialmente de acordo com a documentação. Nesse prazo, o
Licenciante corrige o defeito ou, se não for possível, devolve o valor pago pelo
período não usado.

8.2. **O Software ajuda a encontrar falhas de configuração, mas não garante a
ausência de vulnerabilidades, ataques ou incidentes, não substitui antivírus,
firewall, backup, teste de intrusão nem equipe de segurança, e as notas de risco
são heurísticas.** Fora dos itens 6.2 e 8.1, o Software é fornecido no estado
em que se encontra, na extensão permitida pela lei.

## 9. Limitação de responsabilidade

9.1. **Nenhuma das partes responde por lucros cessantes, perda de receita,
danos indiretos ou perda de dados causada pela falta de backup da outra parte.**

9.2. **A responsabilidade total do Licenciante neste Contrato fica limitada ao
valor pago pelo Cliente nos [12] meses anteriores ao fato.**

9.3. Os limites deste item não se aplicam a dolo ou culpa grave, a violação de
confidencialidade, a violação de propriedade intelectual, a danos a titulares
de dados pessoais causados pelo Licenciante como operador (art. 42 da LGPD),
nem aos casos em que a lei não permite limitação.

9.4. Se o Cliente for considerado consumidor (art. 2º do Código de Defesa do
Consumidor), os itens 9.1 e 9.2 valem somente na medida admitida pelo art. 51,
I, do CDC para consumidor pessoa jurídica.

## 10. Confidencialidade

10.1. Cada parte mantém em sigilo as informações não públicas da outra,
incluindo Dados do Cliente, preços, código e documentação técnica, durante a
vigência e por [5] anos depois, salvo ordem legal ou judicial, caso em que a
parte avisa a outra quando a lei permitir.

## 11. Vigência e término

11.1. O Contrato vigora pelo prazo do Pedido de Compra, com renovação
automática por períodos iguais, salvo aviso contrário com [30] dias de
antecedência.

11.2. Qualquer parte pode rescindir em caso de descumprimento não corrigido em
[15] dias após aviso por escrito.

11.3. No término, o Cliente para de usar o Software, desinstala os agentes e,
no modelo de instalação pelo Cliente, elimina ou guarda os Dados do Cliente sob
sua responsabilidade. Os itens 2.2, 3, 9, 10 e 13 continuam valendo.

## 12. Auditoria de licença

12.1. Uma vez por ano, com aviso de [15] dias, o Licenciante pode pedir uma
declaração da quantidade de Endpoints ativos. O uso acima do contratado é
cobrado pelo preço vigente, de forma proporcional.

## 13. Disposições gerais

13.1. Este Contrato, o Pedido de Compra e seus anexos são o acordo integral
entre as partes. Em conflito, vale o Pedido de Compra, depois o Acordo de
Tratamento de Dados, depois este Contrato.

13.2. Alterações só valem por escrito. Para versões futuras destes termos, o
Licenciante avisa com [30] dias de antecedência; o Cliente pode rescindir sem
multa se não concordar.

13.3. Comunicações são feitas por e-mail para os endereços do Pedido de Compra.

13.4. O Cliente não pode ceder este Contrato sem autorização por escrito.

13.5. Aplica-se a lei brasileira. Fica eleito o foro da comarca de
[CIDADE/UF DA SEDE DO LICENCIANTE OU DO CLIENTE] (o foro precisa ter relação com
o domicílio de uma das partes, art. 63, § 1º, do Código de Processo Civil).

[LOCAL], [DATA].

_________________________ Licenciante

_________________________ Cliente
