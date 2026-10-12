# Berga Sentinel — laboratório VirtualBox em um host Windows

## Topologia e limites

Todos os passos abaixo são MANUAIS. Não foram executados nas VMs nem alteram o
VirtualBox do host. O repositório, agente, coletores e backend da Fase 1 permanecem
independentes. A PoC usa somente `/lab/mtls-probe`; **SQLite não é necessário**.
Testes SQLite da Fase 1 continuam locais/offline, sem serviço de ingestão.

| Máquina | Papel | Host-only (exemplos fictícios) | Segunda placa |
| --- | --- | --- | --- |
| Host Windows | Código e administração | 192.168.56.1/24 | Rede normal do host |
| VM Ubuntu 24.04 | NGINX + probe via socket Unix | 192.168.56.10/24 | NAT individual, DHCP |
| VM Windows 11 | CNG + WinHTTP/Schannel | 192.168.56.20/24 | NAT individual, DHCP |

Host-only conecta host e VMs, sem bridge para a rede física. NAT individual fornece
saída para downloads; não confundir com **NAT Network**, que é outro modo. A Oracle
documenta esses comportamentos em [Virtual Networking](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/networkingdetails.html).

NAT permite saída e acesso a recursos do host: com NAT ligado, o laboratório não
está totalmente isolado da internet. Desconecte o cabo virtual NAT nas duas VMs
depois de baixar dependências e sincronizar relógios, antes dos testes de isolamento.
Não criar port-forward em qualquer placa, bridge, ICS/compartilhamento de internet,
túnel, proxy público ou encaminhamento no roteador. Não desligar firewalls do host/VMs.

## Revisão de compatibilidade da Fase 2A

- O bind privado NGINX e o socket Unix continuam adequados; apontar o bind para
  o IP Host-only, nunca IP NAT, 0.0.0.0 ou `::`.
- Ubuntu terá duas interfaces; nomes como enp0s3/enp0s8 são exemplos, não garantias.
  DHCP só na placa NAT. Host-only deve ter IP fixo e nenhuma rota padrão/DNS público.
- WinHTTP é cliente de saída; não depende de compartilhamento de rede ou de abrir
  portas na VM Windows. Intel PRO/1000 evita precisar instalar driver virtio.
- Windows 11 necessita configuração de VM compatível (EFI/TPM); esta PoC usa CNG
  de software, não atestação TPM. Não contornar requisitos de instalação do Windows.
- CRLF de checkout Windows pode quebrar Bash: `.gitattributes` e exportador
  normalizam os scripts/template/unit para LF.
- VMs compartilhadas, snapshots e clones podem copiar chaves, mesmo não exportáveis
  por API. Criar snapshots-base ANTES de gerar a PKI/chaves CNG.
- Os scripts anteriores recusavam toda repetição. Agora prévia é padrão;
  `--apply` exige confirmação no console. Repetição idêntica não reinstala arquivos;
  divergência de configuração/firewall é recusada, nunca corrigida por reset.

## 1. Criar as VMs e a rede

1. Instale uma versão suportada do Oracle VirtualBox e obtenha ISOs oficiais do
   Ubuntu Server 24.04 LTS e Windows 11. Confira hashes de download. Use licença
   Windows adequada. Extension Pack não é necessário para esta PoC.
2. No gerenciador: **File → Tools → Network Manager → Host-only → Create**.
   Configure o adaptador do host como 192.168.56.1/24 e desative DHCP nessa rede.
   Se o prefixo conflitar com VPN/outra rede, escolha outro RFC1918 e atualize TODOS
   os exemplos. Não renomear/remover redes VirtualBox já usadas por outros projetos.
3. Crie `Berga-Ubuntu-Lab`: sugestão de 2 vCPUs, 2–4 GiB RAM e disco dinâmico
   de 25 GiB. Instale Ubuntu Server pelo console.
4. Crie `Berga-Windows-Lab`: sugestão de 2–4 vCPUs, 8 GiB RAM e disco de 80 GiB,
   EFI e TPM 2.0 conforme suporte do VirtualBox. Reserve RAM para o host; sugestões
   dependem da capacidade disponível. Não altere Hyper-V/VBS do host automaticamente.
5. Nas DUAS VMs, com elas desligadas:
   - Adapter 1: **NAT**, cable connected; tabela de port-forward vazia.
   - Adapter 2: **Host-only Adapter**, mesma rede criada; cable connected.
   - Adapter type: Intel PRO/1000 MT Desktop; promiscuous mode **Deny**.
   - Demais placas desabilitadas. Não escolher Bridged ou NAT Network.
6. Desative clipboard compartilhado, drag-and-drop e shared folders permanentes.
   Compartilhe temporariamente apenas o pacote de código, em modo read-only.
7. Após instalar sistemas/atualizações, crie snapshot-base sem certificados.
   Não clonar/restaurar identidades emitidas como se fossem instalações novas.

Nomes dos menus podem variar conforme versão. Referência: [manual Oracle 7.2](https://download.virtualbox.org/virtualbox/7.2.0/UserManual.pdf).

## 2. Configurar as interfaces no Ubuntu

No console da VM, examine somente interfaces/rotas locais:

```bash
ip -br link
ip -br -4 addr
ip route
```

Identifique placas pelo MAC mostrado nas configurações VirtualBox. Não presumir a
ordem dos nomes. Edite a configuração Netplan existente; evite arquivos concorrentes
que configurem a mesma interface. Exemplo para NAT=enp0s3 e Host-only=enp0s8:

```yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      dhcp4: true
    enp0s8:
      dhcp4: false
      dhcp6: false
      accept-ra: false
      addresses: [192.168.56.10/24]
      optional: true
```

Salve via `sudoedit` em `/etc/netplan/`, com permissão 0600. A aplicação é uma
decisão explícita no console, com possibilidade de rollback:

```bash
sudo netplan generate
sudo netplan try --timeout 120
ip -br -4 addr
ip route
```

Confirme a mudança somente se Host-only estiver correto. A rota padrão vem de NAT;
Host-only tem apenas rota conectada. [Documentação Ubuntu sobre Netplan](https://documentation.ubuntu.com/server/explanation/networking/configuring-networks/).

## 3. Configurar a interface Host-only no Windows 11

Na VM, identifique cada placa pelo MAC local (`Get-NetAdapter`) e pelo VirtualBox.
Em propriedades IPv4 SOMENTE da placa Host-only, configure:

- Endereço 192.168.56.20;
- Máscara 255.255.255.0;
- Gateway vazio;
- DNS vazio; usar hosts para `sentinel.lab.test`.

NAT permanece com IP/DNS automáticos. Não adicionar rota padrão na Host-only,
não habilitar compartilhamento de internet e não abrir regra ampla de entrada.
As alterações são feitas manualmente na VM, nunca pelo script do host.

## 4. Transferir apenas o código permitido

No host, o exportador usa somente Python padrão; não instala dependências:

```powershell
New-Item -ItemType Directory -Force .\lab-artifacts | Out-Null
python .\lab\mtls\export-lab.py --output .\lab-artifacts\berga-code.zip
Get-FileHash -Algorithm SHA256 .\lab-artifacts\berga-code.zip
```

O arquivo existente não é sobrescrito. Para uma revisão nova, use outro nome.
O pacote contém lista fechada de fontes/templates e manifesto de hashes. **Não**
inclui backend de ingestão, `.git`, dados, banco SQLite, certificados, chaves, logs,
venvs ou `.test-tmp`. Leia o manifesto; hash não comprova autoria, então compare
o SHA-256 pelo console/canal administrativo confiável.

Crie uma pasta de staging no host contendo APENAS esse ZIP e compartilhe-a
temporariamente com as VMs como `berga-code`, **read-only**, sem auto-mount.
Nunca compartilhar a raiz do repositório, perfil Windows ou diretório de PKI.

Ubuntu pode precisar das Guest Additions/driver vboxsf. Instale somente na VM,
via NAT, usando pacotes Ubuntu ou ISO Guest Additions correspondente ao VirtualBox;
reinicie a VM se necessário. Exemplo de montagem manual quando o driver estiver
disponível:

```bash
sudo mkdir -p /mnt/berga-code
sudo mount -t vboxsf -o ro berga-code /mnt/berga-code
sha256sum /mnt/berga-code/berga-code.zip
```

Extraia a cópia confiável em `/opt/berga-mtls-lab`, propriedade de root, somente
depois de comparar o hash:

```bash
sudo mkdir -p /opt/berga-mtls-lab
sudo python3 -m zipfile -e /mnt/berga-code/berga-code.zip /opt/berga-mtls-lab
sudo chown -R root:root /opt/berga-mtls-lab
sudo chmod -R go-w /opt/berga-mtls-lab
sudo umount /mnt/berga-code
```

Para nova revisão, não extrair por cima de instalação ativa: compare manifestos
e revise a atualização primeiro. Não executar código diretamente na pasta
compartilhada. No Windows guest, copie/extraia em uma pasta local dedicada.
Depois, desmonte e remova a pasta compartilhada no VirtualBox.

O pacote é um recorte do projeto para venv exclusiva da PoC. Não fornece a aplicação
desktop/CLI `berga-sentinel`, o agente completo nem suíte de testes completa; não
usar esse comando no recorte. Os testes existentes continuam no repositório do host.

Para arquivos públicos posteriores, use SFTP/SCP autenticado na Host-only ou
staging separado. Confira a host key SSH no console Ubuntu antes de aceitar no
cliente; não usar `StrictHostKeyChecking=no`. Não adicionar port-forward para SSH.
Se SSH for necessário, instale/habilite-o manualmente APÓS configurar UFW, restrito
à origem administrativa. A rota de shared folder não exige SSH.

## 5. Preparar Ubuntu, firewall e serviço

Os scripts têm prévia por padrão. `--apply` não basta sozinho: também é necessário
digitar a frase indicada no console. Não há `--yes`, reset UFW ou start automático.

```bash
sudo bash /opt/berga-mtls-lab/lab/mtls/prepare-ubuntu.sh /opt/berga-mtls-lab
# Após revisar a prévia:
sudo bash /opt/berga-mtls-lab/lab/mtls/prepare-ubuntu.sh /opt/berga-mtls-lab --apply
```

Confirmação: `PREPARE UBUNTU`. Instala dependências/venv da VM; não executa comandos
de serviço/firewall. Hooks dos pacotes Ubuntu podem atualizar unidades do sistema.
Repetir reinstala a mesma fonte/dependências sem apagar venv ou gerar certificados.

```bash
LAB_INTERFACE=enp0s8             # conferir: interface Host-only
LAB_SERVER_IP=192.168.56.10
LAB_LAN_CIDR=192.168.56.0/24
LAB_ADMIN_CIDR=192.168.56.1/32    # host Windows, se SSH for usado
sudo bash /opt/berga-mtls-lab/lab/mtls/prepare-firewall.sh \
  "$LAB_INTERFACE" "$LAB_LAN_CIDR" "$LAB_ADMIN_CIDR"
sudo bash /opt/berga-mtls-lab/lab/mtls/prepare-firewall.sh \
  "$LAB_INTERFACE" "$LAB_LAN_CIDR" "$LAB_ADMIN_CIDR" --apply
```

Confirmação: `APPLY FIREWALL`. Entrada negada por padrão, HTTPS só na Host-only,
SSH só da origem administrativa nessa placa. Na primeira execução, regras já
existentes exigem revisão manual. Na repetição, receipt root-only confere parâmetros
e estado; se houve mudança externa, o script aborta sem reset ou reparo automático.

Instale NGINX somente APÓS conferir UFW. Este é outro comando manual que pode
iniciar o site padrão via hooks de pacote; porta 80 já deve estar bloqueada:

```bash
sudo ufw status verbose
sudo apt install nginx
sudo systemctl stop nginx
readlink /etc/nginx/sites-enabled/default
# Confirmar destino exato /etc/nginx/sites-available/default antes de executar:
sudo unlink /etc/nginx/sites-enabled/default
```

Não repetir `unlink` se já não houver link. Não remover sites de outros projetos.
Continue as etapas de [geração PKI/renderização](MTLS_LAB.md#ubuntu-instalação-manual)
do guia mTLS, usando os parâmetros acima. **CA e chave do servidor são geradas
SOMENTE dentro da VM Ubuntu**, fora do código; não copiar para o host/Windows.
O renderizador repetido retorna sem escrever se o conteúdo for idêntico; recusa
conteúdo divergente. PKI existente nunca é regenerada automaticamente.

Instale arquivos com prévia e confirmação explícita:

```bash
sudo bash /opt/berga-mtls-lab/lab/mtls/install-ubuntu.sh \
  /opt/berga-mtls-lab /root/berga-mtls-pki /root/berga-mtls-nginx.conf
sudo bash /opt/berga-mtls-lab/lab/mtls/install-ubuntu.sh \
  /opt/berga-mtls-lab /root/berga-mtls-pki /root/berga-mtls-nginx.conf --apply
```

Confirmação: `INSTALL LAB`. Apenas arquivos ausentes são instalados; arquivos
idênticos ficam intactos; divergentes e symlinks são recusados. Não reescrever
allowlist CNG já modificada com a lista inicial PEM. O script não inicia/habilita
serviços. Alterações futuras são revisadas e aplicadas separadamente.

## 6. Certificados Windows sem transferência de chaves

Siga [o procedimento Windows da Fase 2A](MTLS_LAB.md#vm-windows-chave-local-cng-e-certificado),
com estas adaptações:

1. Gere chaves CNG e CSRs A/B na VM Windows, no mesmo usuário de teste.
2. Transfira somente `client-a.csr` e `client-b.csr` para Ubuntu.
3. Assine localmente na VM Ubuntu. Nunca transferir `ca.key.pem`, `server.key.pem`,
   chaves de clientes PEM ou PFX para o host/VM Windows.
4. Transfira somente CA pública e certificados públicos emitidos.
5. Compare hash da CA pelo console Ubuntu e só então importe-a no CurrentUser Root
   da VM Windows. Não importá-la no host principal.
6. Atualize a allowlist no Ubuntu com fingerprints dos certificados CNG e reinicie
   explicitamente o probe. Não substituir pela allowlist do primeiro pacote PKI.
7. Configure hosts da VM Windows: `192.168.56.10 sentinel.lab.test` (edição
   administrativa manual). Não adicionar esse nome ao DNS público.

Nesta versão, SSH é permitido somente do host .1. Para transferir CSRs/certificados
entre VMs sem ampliar firewall, use staging via host **apenas para arquivos públicos**,
ou shared folder temporária dedicada. Ubuntu copia certificados públicos para a
pasta do operador antes de disponibilizá-los; `/root/berga-mtls-pki` nunca é compartilhado.

## 7. Verificações e testes manuais

Antes dos testes, desconecte Adapter 1 (NAT) nas duas VMs e mantenha Adapter 2.
Sincronize relógios antes disso. Não é preciso instalar ferramentas de scan.

### Inspeção local Ubuntu

```bash
sudo nginx -t
sudo systemctl start berga-mtls-lab
sudo systemctl start nginx
ip -br -4 addr
ip route
sudo ss -ltnp
sudo ss -lxnp
sudo ufw status verbose
```

São comandos de inspeção locais, não scans. Aceitar somente bind
`192.168.56.10:443`, socket `/run/berga-mtls-lab/api.sock`, nenhum listener Python
TCP e nenhuma API de ingestão. Se existir `0.0.0.0:80/443/8000` ou listener IPv6
inesperado, interrompa e revise a configuração completa antes de prosseguir.
SSH, quando habilitado, deve ser restringido pelo UFW conforme plano.

### Conectividade pontual da VM Windows

```powershell
Get-NetIPConfiguration
Test-NetConnection -ComputerName 192.168.56.10 -Port 443
```

Esse comando é uma conexão pontual ao servidor autorizado, não varredura de rede.
Ele NÃO comprova TLS ou autorização. Falha de ping não significa falha HTTPS;
não abrir ICMP indiscriminadamente só para fazer ping funcionar.

Depois execute os dois [probes WinHTTP](MTLS_LAB.md#teste-real-explícito-notebook-e-vm).
Esperado: `mtls_lab_ok` com client-a e client-b. Nenhuma coleta do agente real
é necessária; testes do agente permanecem com fixtures/injeção offline.

| Negativo | Resultado esperado |
| --- | --- |
| HTTPS sem certificado cliente | Falha TLS/rejeição, nunca 200 |
| Cliente B retirado temporariamente da allowlist + restart explícito | B recebe 403; A permanece aceito |
| CA desconhecida, certificado expirado, EKU inadequado | TLS falha; já cobertos nos testes em memória |
| URL com hostname errado | Validação do servidor falha; não usar -k/verify=False |
| Certificado válido em /v1/snapshots | 404, nenhum banco ou ingestão acionado |
| Header de identidade forjado sem certificado | NGINX rejeita antes do probe |
| Acesso pelo IP NAT | Não deve alcançar o listener da PoC; bind/UFW conferidos localmente |
| NAT desconectado | A↔servidor continua funcionando pela Host-only |

Os testes de caminho/headers podem usar curl com certificado fictício de laboratório
quando apropriado, conforme roteiro mTLS; nunca exportar a chave CNG para fazê-los.
Não ampliar portas, adicionar forwarding ou desabilitar firewalls para contornar erro.

## 8. Repetição, rollback e aprovação

Faça snapshot-base antes da PKI. Depois de gerar chaves, tratar snapshots como dados
sensíveis: não exportar/clonar para outras pessoas ou reaproveitar como nova identidade.
Rollback de VM restaura também confiança/credenciais; reconciliar allowlist e certificados.

Prévia dos scripts não altera sistema. Repetição idêntica do instalador/firewall
é no-op; divergência aborta. Se uma execução parcial falhar, não dar reset: inspecione
o estado no console. `prepare-ubuntu` é reexecutável, mas instalação de pacotes
precisa sempre de confirmação e NAT temporário. Alterações de allowlist/restart
continuam operações manuais, com revisão explícita.

Encerrar: parar serviços manualmente, remover compartilhamentos temporários,
retirar raiz do lab somente da VM e destruir as VMs descartáveis quando aprovado.
Nenhum script desativa firewall ou remove certificados automaticamente.

### Checklist de aprovação

- [ ] Host-only único, DHCP desligado, IPs sem conflito.
- [ ] NAT individual sem port-forward; sem bridge/ICS; NAT desligado durante testes.
- [ ] Ubuntu Host-only estático sem gateway; Windows Host-only sem gateway/DNS.
- [ ] Código transferido pela lista fechada; nenhum segredo ou backend de ingestão.
- [ ] Prévia/confirmacões dos scripts revisadas no console.
- [ ] UFW restrito à interface Host-only; nenhuma abertura no NAT.
- [ ] NGINX apenas no IP Host-only; backend apenas em socket Unix.
- [ ] Chaves privadas permanecem na VM que as gerou.
- [ ] A/B aceitos; negativos TLS/allowlist/rota aprovados.
- [ ] Repetição idêntica não muda arquivos/firewall/serviços.
- [ ] Nenhum scan, banco real, commit, push ou enrollment definitivo.

## Testes automatizados e pendências

Resultado desta adaptação: **186 testes executados, 185 aprovados, 1 ignorado,
zero erros/falhas**. São oito testes novos de transferência/repetição/segurança de
planejamento. O ignorado é o teste de rede real. As três variáveis de autorização
de scan ficaram ausentes; conexões externas/subprocessos reais foram bloqueados
durante a suíte. Foram reutilizadas as dependências temporárias existentes no host,
sem instalação adicional. Os três scripts Bash passaram em `bash -n`, sem execução.

Os testes locais verificam exportação por allowlist, normalização LF, hashes,
renderização repetível e proteções dos scripts; a suíte TLS anterior permanece.
Nenhuma VM, VBoxManage, CNG real, NGINX, UFW ou serviço foi executado pelo Codex.
Configuração Bash/UFW real e comunicação entre VMs dependem da aprovação manual
acima. Não considerar testes de texto/planejamento equivalentes à implantação real.
