# Refinamento visual 01 — protótipo isolado

Antes: fonte congelada em `before-source/` no início desta rodada. Depois: fonte
atual em `../../index.html`. Ambos usam o mesmo `fixtures.js`, confirmado por
SHA-256 `45819d7b4e3e96060ed0e7ccd3ca3ebbf504881244b48981c5ea84d4ecfd5ad0`.
Cliente principal: 10 registrados; página: 8; achados atuais: 3 (Alta); cobertura:
1/8. Nenhuma contagem, estado, evidência ou identidade sintética foi alterada.

| Aspecto | Refinamento |
| --- | --- |
| Legibilidade | Rótulos, textos de contexto e legendas maiores e com maior contraste; valores do gráfico deixam de ser reduzidos pela escala de texto do SVG. |
| Desktop | Composição inicial completa cabe em 1440×1000; divisórias e indicadores abertos permanecem. |
| Severidades | Escala com espaço acima do maior valor, guias discretas e rótulos HTML de tamanho fixo; zeros continuam explícitos. A escala não altera as contagens. |
| Mobile | Atualização passa à navegação superior; aviso de protótipo fica junto ao contexto do título. Cabeçalho: 126→91 px; bloco de metadados: 42→48 px, com controle de toque de 44 px. Soma dos dois blocos: 168→139 px. |
| Toque e teclado | Botões visíveis no mobile têm área mínima de 44×44 px; fechar diálogo também. Ativação por Enter, Escape, restauração e visibilidade do foco verificadas. |
| Densidade mobile | A página completa cresce de 1993 para 2143 px para comportar texto legível e alvos de toque. Os três dispositivos prioritários e as informações críticas permanecem disponíveis; não foram suprimidos para reduzir altura. |

As capturas em `captures/` foram produzidas pelo Microsoft Edge em arquivos
locais, com mesma fixture, cliente, filtros iniciais e referência temporal. Há
quadros exatos e capturas completas para desktop 1440×1000, notebook 1100×800 e
mobile 390×844, além de comparações lado a lado em HTML e PNG.

`checks.json`: 45 verificações comparativas aprovadas, fixture idêntica e nenhum
erro JavaScript. `capture.mjs`: 26 verificações locais existentes aprovadas.
São testes de protótipo: não comprovam autenticação ou integração operacional.
Frontend funcional, assets publicados, API e autenticação permanecem intactos.
Integração depende de aprovação final.
