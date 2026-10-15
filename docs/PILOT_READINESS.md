# Prontidão para piloto e demonstração

## Critérios locais
- [x] C0.7 integrada na branch exclusiva, main/worktrees preservadas.
- [x] Bytes/IDs históricos e retry v2 preservados.
- [x] Runner contínuo de agente e fila/retry em fixtures offline.
- [x] EXE Windows e tar Ubuntu realmente construídos.
- [x] Instalação limpa, atualização, rollback e desativação finais comprovados no laboratório.
- [x] Dashboard final desktop/notebook/mobile verificado no Edge contra wheel instalada.
- [x] Recuperação UDS, SIGTERM e fluxo final Linux integrado verificados.
- [x] Gates finais dirigidos e wheel instalada em Windows 3.12/3.14 e Linux 3.12.
- [ ] CI remoto e suíte global final em todos os runtimes declarados.

## Bloqueios operacionais/comerciais
- [ ] Endpoint Windows nominalmente autorizado, coleta real e ACK mTLS.
- [ ] Conta/SCM/CNG do serviço Windows homologados; certificado não exportável.
- [ ] IdP externo, grants, revogação e expiração homologados.
- [ ] TLS/NGINX/permissões/systemd e restart operacional autorizados e testados.
- [ ] Retenção, backup/restauração, capacidade e recuperação sob carga definidos.
- [ ] Assinatura e direitos de redistribuição de runtime/dependências confirmados.
- [ ] GitHub CI e runtimes legados executados.
- [ ] Navegadores adicionais e dispositivos móveis físicos.
- [ ] Aceite comercial, suporte, licenciamento e termos definidos pelo responsável.

## Demonstração honesta
1. Entrar via OIDC e selecionar cliente autorizado.
2. Mostrar totais do cliente versus métricas da página.
3. Abrir endpoint, inventário e procedência/timestamps.
4. Demonstrar achados atuais, evidência parcial e dados antigos.
5. Abrir timeline por snapshot/versão, sem tendência inventada.
6. Demonstrar atualização preservando interação e bloqueio entre clientes.
7. Identificar explicitamente fixture sintética versus coleta real homologada.

Não prometer “online”, ausência de risco, cobertura completa de Windows, detecção
de malware, pentest automático ou homologação comercial. UI de laboratório com
IdP sintético não prova integração com provedor externo.


Desinstalação testada é desativação conservadora: mantém estado e archives.
O produto não oferece remoção automática de dados/serviços permanentes.
Um EXE intermediário teve bloqueio Code Integrity 4551; o artefato final
executou sem alterar política. Confiança/assinatura ainda exigem homologação.
Migração de instalação histórica não gerenciada para o instalador novo é
NÃO VERIFICADA; destinos não gerenciados são recusados, sem recadastro.
