# Componentes de terceiros

Inventário das licenças do que o Sentinel redistribui. Gerado a partir de
`requirements/linux-py312.lock.txt` e dos metadados de cada pacote instalado;
`tests/test_third_party_notices.py` falha se o lock mudar sem este arquivo.

Este inventário não é parecer jurídico. A decisão sobre os termos comerciais e
a revisão das obrigações abaixo cabem ao responsável pelo produto.

## Agente Windows (EXE)
O instalador embute o runtime CPython 3.12 (python.exe, DLLs e biblioteca
padrão, sem pip, tkinter e testes) e o código do Sentinel. O agente não usa
pacotes de terceiros fora da biblioteca padrão.

| Componente | Licença | Obrigação principal |
|---|---|---|
| CPython 3.12 | PSF-2.0 | Manter o `LICENSE.txt` do Python, que o build já copia para `runtime/` |
| Microsoft Visual C++ runtime (`vcruntime140*.dll`) | Termos de redistribuição da Microsoft | Distribuir só como parte do runtime Python, sem alteração |

## Servidor Ubuntu (pacote offline)
O pacote leva as wheels abaixo, instaladas num venv privado.

| Pacote | Versão | Licença |
|---|---|---|
| annotated-doc | 0.0.5 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.15.1 | MIT |
| certifi | 2026.10.18 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.2 | MIT |
| click | 8.5.0 | BSD-3-Clause |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| fastapi | 0.142.4 | MIT |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httpx | 0.28.1 | BSD-3-Clause |
| idna | 3.20 | BSD-3-Clause |
| opentelemetry-api | 1.45.2 | Apache-2.0 |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause |
| pillow | 13.0.0 | MIT-CMU |
| pycparser | 3.11 | BSD-3-Clause |
| pydantic | 2.14.1 | MIT |
| pydantic_core | 2.50.1 | MIT |
| reportlab | 5.0.1 | BSD-3-Clause (ReportLab) |
| setuptools | 84.1.0 | MIT |
| starlette | 1.7.0 | BSD-3-Clause |
| typing-inspection | 0.4.4 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| uvicorn | 0.54.0 | BSD-3-Clause |

## Dados embutidos
| Dado | Origem | Licença |
|---|---|---|
| `src/berga_sentinel/data/oui.csv` (fabricantes por prefixo de MAC, 35 mil MA-L) | Registro público MA-L da IEEE Registration Authority, na cópia do pacote `netaddr` 1.3.0 (`netaddr/eui/oui.txt`) | Registro público da IEEE; a cópia do `netaddr` é distribuída sob BSD-3-Clause. Só nome do fabricante e prefixo são mantidos (sem endereço postal) |

## Pontos de atenção
- Quase tudo é permissivo (MIT, BSD, Apache-2.0, PSF): basta manter os avisos
  de copyright e licença, que já vêm dentro de cada wheel (`*.dist-info`).
- **certifi (MPL-2.0)** é copyleft fraco por arquivo: pode ser redistribuído
  sem alteração junto de software fechado, desde que o código-fonte do certifi
  continue disponível (o projeto é público no GitHub e no PyPI). Não o modifique.
- O dashboard web não usa bibliotecas JavaScript de terceiros.
- A licença do próprio Sentinel ainda não foi definida (não há `LICENSE` no
  repositório).

