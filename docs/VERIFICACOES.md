# Verificações e interpretação

Este guia separa comportamento implementado do planejado. `security --doctor` implementa a busca local de executáveis selecionados no `PATH` e mostra nomes de pacotes Arch conhecidos. Pacman, UFW, OpenSnitch, SS, Systemctl, Loginctl e Journalctl podem ser executados pelo coordenador e salvam evidências em relatório. A cobertura em sistema Arch instalado ainda precisa ser confirmada em ambiente isolado.

## Princípios

As ferramentas deverão ser executadas sequencialmente. O ClamAV poderá usar processamento paralelo internamente. A instalação de dependências exige consentimento explícito; se recusada, indisponível ou em modo não interativo, a etapa será registrada. UFW e SS já seguem esse fluxo para `ufw` e `iproute2`. A aplicação também deverá registrar acesso negado, falha e cobertura parcial. Apenas subprocessos que precisem de privilégios deverão solicitá-los.

As verificações já implementadas podem ser selecionadas em sequência com `--tool`; a ordem das opções é preservada e todas as etapas ficam em um relatório. Se uma dependência for ignorada, as verificações restantes ainda são tentadas. OpenSnitch e Systemctl agora têm adaptadores e `security --network` tenta executar o perfil de rede completo. O container de desenvolvimento não tem UFW/OpenSnitch nem systemd ativo, então esse ambiente comprova somente saídas parciais e falhas controladas.

Detecções, avisos e erros têm significados diferentes. Saída de uma ferramenta é evidência para investigação, não diagnóstico automático de invasão. Uma etapa sem acesso a todos os dados necessários não deve ser apresentada como aprovada.

## Ferramentas

| Ferramenta | Objetivo e resultado esperado | Privilégios e limitações a validar |
| --- | --- | --- |
| Pacman | Implementado por `pacman --color=never -Qkk`, consulta local e somente leitura. A opção `-Qkk` verifica arquivos dos pacotes instalados com detalhes adicionais, incluindo permissões, tamanhos e horários nos pacotes com metadados mtree. Avisos da saída são classificados como avisos, nunca como ameaças. | Roda sem elevação. A cobertura depende da base local, dos metadados disponíveis e do acesso do usuário; alterações legítimas também podem gerar aviso. A saída completa deve ser revisada para entender cada divergência. |
| FreshClam | A auditoria `--tool freshclam` é somente local: `freshclam --version` e horários de modificação de `.cvd`/`.cld` em `[clamav].signature_directory` (padrão `/var/lib/clamav`). `--update-only` chama `/usr/bin/freshclam` uma vez, sem `--daemon`, usando `freshclam.conf`. | Consulta local não acessa rede nem valida criptograficamente as bases; idade é uma estimativa. Atualização explícita pode acessar a rede e escrever assinaturas. Só o subprocesso de atualização solicita privilégios; `--non-interactive` usa `sudo -n`. O SimpleSecurity não edita a configuração nativa e não inicia uma varredura nessa ação. |
| ClamAV | Integração cliente limita a 1–64 processos `clamdscan --fdpass --infected --file-list`, um por lote equilibrado; detecta saídas `FOUND` e registra assinatura como ameaça para revisão. O relatório mantém PID, estado, duração, código e saída/erro de cada worker. | Exige `clamd` ativo, socket e assinaturas utilizáveis. Ainda não inicia nem encerra daemon. O limite de processos clientes não muda `MaxThreads` e não coordena clientes externos; o daemon pode reduzir o paralelismo efetivo. O inventário ignora exclusões, links simbólicos, arquivos especiais e montagens internas; falhas de enumeração são erros de cobertura. A configuração nativa do daemon pode limitar cobertura adicional. Nenhuma opção de remoção, cópia ou quarentena é usada. |
| Rkhunter | Procurar indícios de rootkits, backdoors e alterações suspeitas. | Pode precisar de privilégios para cobertura adequada. Avisos e códigos diferentes de zero não significam automaticamente comprometimento. |
| Lynis | Auditar configurações e apresentar avisos e sugestões. | Algumas verificações precisam de privilégios; sugestões dependem do contexto do sistema. |
| UFW | Implementado por `security --tool ufw` com `/usr/bin/ufw status verbose`; o resultado é salvo no relatório. Estado inativo gera aviso, nunca ameaça. | Executa o binário absoluto com privilégios, sem resolver ferramentas elevadas pelo `PATH`. Se o binário faltar, solicita confirmação antes de oferecer `/usr/bin/pacman -S --needed ufw`. A saída do Pacman também é transmitida ao terminal e gravada com duração, PID e código de saída. A consulta cobre regras gerenciadas pelo UFW e não revela toda configuração de firewall. `--non-interactive` registra instalação e consulta como ignoradas se o pacote faltar. |
| OpenSnitch | Implementado: `systemctl show --property=LoadState --property=ActiveState --value opensnitchd.service`. Estado ativo não gera achados; unidade ausente ou inativa gera aviso. | Usa a unidade `opensnitchd.service` do pacote Arch `opensnitch`. Não consulta as regras, não comprova filtragem de conexões e roda sem elevação. A consulta real do serviço requer systemd em execução. |
| SS | Implementado por `security --tool ss` com `/usr/bin/ss -H -a -n -t -u -p`. Salva sockets TCP/UDP e conexões visíveis ao usuário no relatório, sem classificar portas como ameaças. | Executa como usuário comum. `-a` inclui sockets em escuta e não escuta; `-n` mantém portas numéricas; `-p` mostra processos quando visíveis. Se ausente, oferece `iproute2` com consentimento interativo. |
| Systemctl | Implementado: `systemctl --no-pager --no-legend --plain --type=service --state=active list-units`. A saída completa é salva como evidência e nenhum serviço ativo é automaticamente classificado como suspeito. | Executa sem elevação. A consulta falha e fica registrada se o gerenciador systemd não estiver ativo ou acessível; Docker não comprova a lista real do host. |
| Loginctl | Implementado por `loginctl --no-pager --no-legend list-sessions`; registra as sessões visíveis sem classificar sessões como ameaças. | Executa sem elevação. A visibilidade depende do systemd-logind e do ambiente. Sem systemd ativo, a falha é registrada; o container descartável não representa as sessões do host. |
| Journalctl | Implementado para consultar o journal do sistema com `journalctl --no-pager --system --output=short-iso --facility=auth,authpriv --since="N hours ago"`. Por padrão, N é 24; em `--full`, é no mínimo 168 horas (sete dias). `[journalctl].since_hours` aceita a janela configurada, e valores maiores são preservados também em `--full`. Eventos são evidências e não geram achados automaticamente. | O subprocesso solicita elevação para tentar ler o journal completo; a aplicação permanece como usuário comum. A leitura depende do mecanismo de privilégio, permissões, facilities registradas e retenção. Ausência de eventos não comprova ausência de incidentes. Registros podem conter dados pessoais. |

`security --update-only` é uma ação explícita distinta: executa `/usr/bin/freshclam` em modo de atualização sob demanda, sem `--daemon`, respeitando a configuração existente `freshclam.conf`. Pode baixar e gravar bases no diretório definido por essa configuração. Apenas o subprocesso recebe o wrapper de privilégio; em modo não interativo usa `sudo -n` e não pede senha. A operação não inicia ClamAV, não examina arquivos e não modifica configurações. O relatório guarda saída e falhas, inclusive falha de privilégio ou rede. A combinação com ferramentas permite apenas `--tool freshclam`.

## Configuração

A configuração TOML usa `$XDG_CONFIG_HOME/simplesecurity/config.toml`, com fallback para `~/.config/simplesecurity/config.toml`. `--config-init` cria um exemplo sem sobrescrever, `--config-show` mostra os valores e `--config-check` valida. A configuração padrão funciona sem arquivo e contém opções das ferramentas, threads, diretório local de assinaturas e caminhos/exclusões do ClamAV e janela do Journalctl. `clamav.signature_directory` é um caminho absoluto só para consulta; o programa não altera `freshclam.conf` nem `clamd.conf`. Argumentos CLI prevalecem sobre valores do usuário, que prevalecem sobre padrões. TOML inválido, chaves desconhecidas, zero threads e valores de threads acima de 64 são rejeitados. A prévia `--plan` não executa as ferramentas.

`security --doctor` respeita a seleção por `--tool`, os aplicativos habilitados na configuração e o perfil (`--network` ou `--full`). Ele procura os executáveis correspondentes no `PATH`, exige permissão de execução em Linux e informa o caminho encontrado. Para ausências, mostra o pacote Arch associado e um comando manual sugerido. O comando é somente diagnóstico: não testa permissões de auditoria, estado de serviços nem instala pacotes. Nas auditorias UFW e SS, a oferta de instalação usa resposta padrão negativa; em modo não interativo, não pergunta nem instala.

`security --network` seleciona UFW, OpenSnitch, SS e Systemctl. O perfil mantém essa ordem e gera um único relatório; ferramentas ausentes são registradas como ignoradas, sem interromper as verificações independentes. O status de OpenSnitch é apenas o estado de sua unidade systemd, não uma validação de regras de saída.

## Escopo da varredura

O perfil padrão deverá usar uma lista explícita de diretórios do sistema, como `/etc`, `/usr`, `/boot` e partes a definir de `/var`. Arquivos pessoais, discos adicionais, sistemas virtuais e caches desnecessários deverão ser excluídos. A implementação deve considerar montagens e links simbólicos e informar exclusões e erros de leitura.

O perfil completo deverá ampliar o escopo, inclusive para arquivos pessoais e outros sistemas de arquivos acessíveis. O usuário também poderá selecionar caminhos explicitamente. A lista efetiva deverá ser apresentada antes da execução e registrada no relatório; nenhum perfil poderá garantir cobertura de arquivos inacessíveis.

## ClamAV e assinaturas

`security --tool clamav` enumera arquivos regulares em `/etc`, `/usr`, `/boot`, `/opt` e `/var/lib/pacman/local`. O perfil completo também inclui `/home`, `/root`, `/tmp` e `/var/tmp`; `--path` substitui os diretórios configurados para a execução. A enumeração aplica `clamav.exclude`, ignora links simbólicos e pula montagens internas e arquivos especiais. Caminhos configurados e exclusões precisam ser absolutos. O inventário é dividido round-robin em lotes equilibrados, cada lista temporária tem permissão `0600` e é removida após a etapa. Falhas e raízes inacessíveis ficam no relatório como erros de cobertura.

Cada lote executa `clamdscan --fdpass --infected --file-list <lista>` em um processo cliente. `--threads N` e `[clamav].threads` limitam a 1–64 o número de processos simultâneos do SimpleSecurity; o limite vale apenas para esta execução. O daemon pode reduzir o paralelismo conforme `MaxThreads`, que não é consultado nem alterado. A aplicação usa configurações nativas sem alterá-las, mas ainda não inicia um daemon quando não há um ativo. Socket indisponível, base ausente ou configuração do daemon podem fazer a etapa falhar ou reduzir sua cobertura. Em terminal interativo, `sudo -v` valida a autorização uma vez antes dos scanners; os workers usam `sudo -n`. Sem TTY, não há prompt. A demonstração em Docker não consegue elevar privilégios nem acessar um serviço ClamAV do host.

O relatório inclui uma entrada por worker, com estado, PID, duração, código de saída, erro e arquivos privados com stdout/stderr. Se um lote detectar uma ameaça enquanto outro falhar, o relatório preserva ambos os achados. O código 1 com linhas `FOUND` gera detecções e marca o worker como concluído; falha em outro worker permanece como erro/incompletude. Uma assinatura é evidência para revisão, não prova isolada de comprometimento. Nenhuma detecção modifica arquivos.

Ver [documentação oficial de varredura ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html), [manual clamdscan do Arch](https://man.archlinux.org/man/clamdscan.1.en) e [protocolo do daemon](https://docs.clamav.net/manual/Usage/ClamdProtocol.html).

## Progresso e relatório

O acompanhamento local deverá registrar estado, duração, saída, erros e código de retorno de cada processo, quando disponíveis, sem enviar telemetria a terceiros. A barra geral deverá contar etapas encerradas em relação às selecionadas, incluindo falhas e etapas ignoradas. Isso não é uma medida do tempo restante. Cada etapa deverá informar duração; porcentagens individuais só serão exibidas quando existir uma medida confiável.

O modelo de relatório registra escopo, resultados, stdout/stderr, falhas e limitações. As gravações usam manifestos JSON atualizados por etapa e artefatos binários, com permissões privadas. `security --tool ufw` e `security --tool ss` geram relatórios, e `security --report` consulta o mais recente. O conteúdo pode conter dados pessoais e de rede; revise antes de compartilhar. Para limites de gravação, consulte o [plano](PLANO.md).

## Fontes para implementação

- [Manual do UFW no Arch](https://man.archlinux.org/man/ufw.8.en)
- [Manual do Pacman no Arch](https://man.archlinux.org/man/pacman.8.en)
- [Pacotes oficiais do Arch: Pacman](https://archlinux.org/packages/core/x86_64/pacman/), [ClamAV](https://archlinux.org/packages/extra/x86_64/clamav/), [Rkhunter](https://archlinux.org/packages/extra/any/rkhunter/), [Lynis](https://archlinux.org/packages/extra/any/lynis/), [UFW](https://archlinux.org/packages/extra/any/ufw/), [OpenSnitch](https://archlinux.org/packages/extra/x86_64/opensnitch/), [iproute2](https://archlinux.org/packages/core/x86_64/iproute2/) e [systemd](https://archlinux.org/packages/core/x86_64/systemd/)
- [Lista de arquivos do pacote Arch UFW](https://archlinux.org/packages/extra/any/ufw/files/) (confirma `/usr/bin/ufw`)
- [Manual do `ss(8)` no Arch](https://man.archlinux.org/man/ss.8)
- [Lista de arquivos do pacote Arch iproute2](https://archlinux.org/packages/core/x86_64/iproute2/files/) (confirma `/usr/bin/ss`)
- [Documentação do `systemctl`](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html), [`loginctl`](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html) e [`journalctl`](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [Manual do Rkhunter](https://man.archlinux.org/man/rkhunter.8)
- [Documentação do Lynis](https://cisofy.com/documentation/lynis/)
- [Documentação oficial do OpenSnitch](https://github.com/evilsocket/opensnitch/wiki)
- [Lista de arquivos do pacote OpenSnitch no Arch](https://archlinux.org/packages/extra/x86_64/opensnitch/files/) (confirma `opensnitchd` e `opensnitchd.service`)

Os comandos devem ser validados em manuais oficiais para as versões suportadas antes de implementar as auditorias. O catálogo do `--doctor` consulta executáveis como `freshclam`, `clamd` e `clamdscan` do pacote `clamav`, `opensnitchd` do pacote `opensnitch`, `ss` do pacote `iproute2` e `systemctl`, `loginctl` e `journalctl` do pacote `systemd`. O pacote Arch e o manual confirmam a disponibilidade dos binários; não garantem que serviços estejam ativos.

Consulte as [decisões para a primeira versão](DECISOES.md) para os perfis, configuração, dependências, concorrência, relatórios e distribuição definidos. Esse documento prevalece sobre pontos anteriormente apresentados como pendentes ou exemplos neste arquivo.
