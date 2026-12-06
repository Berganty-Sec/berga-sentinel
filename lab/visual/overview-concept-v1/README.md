# Visão Geral — protótipo visual isolado

Abra `index.html` diretamente no Edge. Não exige servidor, instalação ou internet.
Os arquivos desta pasta não são importados pelo dashboard funcional nem publicados
pelo gateway. Não há API, autenticação, polling real, armazenamento ou tokens.

A fixture fixa representa os casos de `tests/gateway_uds_lab.py`: TEST-PC com
Defender/UAC desabilitados, LAB-0 parcial, LAB-1 antigo e endpoints sem observações.
Os IDs adicionais são sintéticos e os totais são calculados do conjunto: cliente
principal com 10 registros, página de 8, três achados atuais de severidade alta,
uma análise completa e atual. O segundo cliente tem um registro sem observação
nesta prévia. Total sintético autorizado: 11. Nenhum nome comercial foi inventado.

Navegação superior, seleção de cliente, filtros, expansão da lista, detalhes de
evidências, histórico limitado, menu de sessão e carregamento de prévia são
interações visuais locais. Atualizar não muda a fixture nem a referência temporal.

Composição: faixa superior de identidade e contexto; indicadores abertos; gráficos
circulares/colunas com contagens; central de priorização com motivos e ação de
revisão. Azul/ciano pontuais, âmbar apenas nos estados/achados que o justificam,
sem score agregado ou tendência. Bahnschrift e Arial locais, com fallback sans-serif.

As capturas finais são geradas em `captures-final/`; `captures/` preserva a primeira
iteração visual. O script `capture.mjs` usa
Playwright existente, abre somente arquivos locais e não instala dependências.

O refinamento e as comparações antes/depois estão em `reviews/refinement-01/`.
Veja `NOTES.md` nessa pasta. `review.mjs` confirma a fixture idêntica por hash,
gera os três tamanhos e verifica os alvos de toque e navegação por teclado.
