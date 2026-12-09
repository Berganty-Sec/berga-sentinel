# Gateway de operadores — gateway.v1

Gateway HTTPS em foreground, separado da ingestão mTLS. Não instala serviço,
não cria usuário nem concede permissões. O cadastro `operators` e
`operator_permissions` existente permanece a única fonte de autorização.

Perfil OIDC suportado: Authorization Code, PKCE S256, `state` vinculado ao
navegador, `nonce`, resposta `form_post`, autenticação `client_secret_basic` e
assinatura RS256 (RSA 2048–4096). Discovery/JWKS/token devem ter a mesma origem
HTTPS do issuer configurado; provedores com endpoints em outras origens exigem
revisão explícita, não uma liberação automática. Claims obrigatórias incluem
iss/sub/aud/exp/iat/auth_time/nonce; azp é exigido para múltiplas audiences.
Algoritmos alternativos, URLs em headers JOSE e claims incompatíveis são recusados.

Cache JWKS é limitado e substituído na atualização; kid desconhecido pode
provocar uma atualização sujeita a cooldown. Cache expirado não é usado quando
o IdP está indisponível. O ID token só prova o login; a sessão do painel dura
enquanto houver uma aba aberta, com dois limites no servidor: inatividade
(`idle_seconds`, padrão 600 s; uma aba aberta consulta o gateway a cada 10-60 s)
e prazo absoluto (`session_seconds`, padrão 43200 s = 12 h, máximo 24 h). O
cookie de sessão não tem Max-Age. Cada aba guarda só um marcador sem segredo em
`sessionStorage`; ao abrir o painel sem marcador, ele só continua se for a
primeira página após o login (`new_login`, informado uma única vez) ou se outra
aba aberta responder pelo `BroadcastChannel`. Caso contrário a página encerra a
sessão (logout com CSRF) e pede login de novo. Todo login manda `prompt=login`
e `max_age` ao IdP, então senha e segundo fator são pedidos mesmo que o IdP
ainda tenha sessão SSO, e `auth_time` precisa ser deste fluxo. Não há refresh
token nem logout global no IdP; operador desativado ou permissão revogada é
recusado na consulta seguinte, sem esperar a sessão acabar. Logout local exige POST, Origin e CSRF e apaga a sessão no servidor.
Revogação de cliente/operador é revalidada nas consultas subsequentes.

Fluxos/sessões ficam no mesmo SQLite, em tabelas adicionais, com conteúdo AES-GCM
e identificadores aleatórios armazenados somente como hashes. Tokens OAuth não
são persistidos, retornados ao browser ou encaminhados ao dashboard. Cookies
`__Host-*` são Secure/HttpOnly; sessão SameSite=Lax, fluxo SameSite=None para o
callback form_post. O token anti-CSRF aparece apenas no formulário de logout;
não é uma credencial OAuth/sessão. Callback GET/query é recusado para não colocar
códigos em URL/access log. Sessão é renovada em novo login e a anterior invalidada.

O gateway reconstrói as assertions privadas a partir da sessão validada. Headers
externos de operador/agente/Authorization não são encaminhados. Somente as
quatro rotas GET dashboard.v1 passam ao socket proprietário 0600 em diretório
0700, com owner igual ao processo. Não há endpoint público de snapshots/status
administrativo. Limites e ACL da API permanecem ativos. Runtime não confia em
forwarded headers, exige TLS, verifica arquivos privados e usa listener 127.0.0.1.

## Operação futura, somente após autorização

O template `deploy/gateway.json.example` não contém segredos. Use configuração
real em arquivo 0600, diretório 0700, com caminhos absolutos sem symlinks/hardlinks.
Client secret tem 32–256 caracteres ASCII; chave de gateway e chaves de sessão/
cursor são valores independentes de 32 bytes em hexadecimal. Nunca reutilize
credenciais/certificados do agente. Banco existente deve estar 0600 e já ter os
esquemas de operadores/projeção/análise/worker. Chaves e certificados não são
gerados pelo runtime. Para CA privada OIDC, adicione `oidc_ca_file` autorizado;
verificação TLS permanece habilitada. O extra `dashboard-gateway` declara as
quatro bibliotecas já utilizadas pelo backend/testes. O ambiente Ubuntu existente
foi usado para validar compatibilidade; esta sprint não instala dependências.

```sh
python -m berga_sentinel.backend.gateway_runtime --config /CAMINHO/APROVADO/gateway.json prepare
python -m berga_sentinel.backend.gateway_runtime --config /CAMINHO/APROVADO/gateway.json prepare --apply
python -m berga_sentinel.backend.gateway_runtime --config /CAMINHO/APROVADO/gateway.json internal-api
python -m berga_sentinel.backend.gateway_runtime --config /CAMINHO/APROVADO/gateway.json gateway --port 8443
```

Startup não migra. `prepare --apply` altera somente as tabelas de fluxos/sessões
e somente após aprovação operacional. Ctrl+C encerra; socket criado pela invocação
é removido somente se seu inode ainda corresponder. Socket preexistente nunca é
substituído automaticamente. Access logs ficam desativados. A página inicial
agora serve o dashboard autenticado; veja `DASHBOARD_WEB.md` para build e ensaio.

## Ensaios reproduzíveis

```powershell
.\.venv\Scripts\python.exe -B tests/run_offline.py --dependency-path .test-tmp/backend-deps --pattern test_backend_gateway.py
```

Esse teste Windows usa ASGI para protocolo/ACL, não comprova UDS/TLS. Em Linux
isolado, com dependências existentes e source no PYTHONPATH:

```sh
PYTHONPATH=src python -B tests/gateway_uds_lab.py
```

O ensaio Linux abre somente listeners temporários loopback e um UDS privado.
Gera PKI/SQLite/configuração exclusivamente temporários, valida TLS e faz Code/
PKCE/JWKS através de HTTPS real. Não usa mocks para substituir componentes;
guards impedem destinos de rede fora dos sockets locais do ensaio. Identidade
é sintética num provedor compatível de laboratório, não homologação de IdP
externo, navegador real, serviço Ubuntu instalado ou exposição pública.
