# Base local de fabricantes OUI

`oui.csv` contém o registro MA-L completo da IEEE (cerca de 35 mil prefixos de 24 bits), só com prefixo e nome do fabricante. O endereço MAC identifica o fabricante registrado para a interface de rede, não necessariamente a marca/modelo do aparelho: um PC com placa-mãe Gigabyte aparece como "GIGA-BYTE TECHNOLOGY", um roteador de operadora como "Nokia Shanghai Bell". Endereços MAC locais/aleatórios (celulares, Windows com MAC aleatório no Wi-Fi) não permitem essa inferência.

Origem: registro público MA-L da IEEE Registration Authority, copiado de `netaddr/eui/oui.txt` do pacote `netaddr` 1.3.0 (BSD-3-Clause, PyPI). Cerca de 40 prefixos antigos de Samsung, Xiaomi, Google, Motorola, Epson, Brother, Canon e HP mantêm o nome curto que já vinha na base anterior. O Sentinel não envia MACs a serviços externos; a consulta é sempre local.

Para atualizar: baixe o wheel atual do `netaddr` no PyPI, extraia `netaddr/eui/oui.txt` e regere o CSV com as linhas `XXXXXX (base 16) Fabricante` (cabeçalho `Registry,Assignment,Organization Name`). Para usar outra base CSV com cabeçalhos `Assignment` e `Organization Name`, defina a variável de ambiente `BERGA_OUI_DATABASE` apontando para o arquivo. A leitura suporta prefixos MA-L, MA-M e MA-S.
