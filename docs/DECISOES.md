# Decisões para a primeira versão

Estas decisões orientam a implementação do SimpleSecurity em Rust. O projeto está em implementação inicial; consulte o README e o progresso para distinguir adaptadores já disponíveis das ferramentas pendentes. Comandos e configurações devem ser verificados em Arch Linux antes de declarar suporte completo.

## Perfis e escopo

Todas as onze ferramentas ficam habilitadas no perfil padrão e completo, sujeitas à disponibilidade e permissões. O perfil de rede seleciona UFW, OpenSnitch, SS e Systemctl. A execução é sequencial, com concorrência apenas na varredura do ClamAV.

O ClamAV verifica `/etc`, `/usr`, `/boot`, `/opt` e `/var/lib/pacman/local` por padrão. O perfil completo amplia para os arquivos locais regulares do sistema, incluindo `/home`, `/root`, `/tmp` e `/var/tmp`. Excluir sistemas virtuais (`/proc`, `/sys`, `/dev`, `/run`), caches desnecessários e compartilhamentos. Discos adicionais exigem caminhos explícitos mesmo no perfil completo. Detectar montagens, inclusive bind mounts, e evitar seguir links simbólicos. Registrar cobertura, exclusões e erros de acesso.

## Dependências

Usar os repositórios oficiais do Arch, sem integração com AUR inicialmente. Mapear ClamAV, FreshClam e sigtool para `clamav`, Rkhunter para `rkhunter`, Lynis para `lynis`, UFW para `ufw`, OpenSnitch para `opensnitch`, SS para `iproute2`, utilitários systemd para `systemd` e Pacman para `pacman`. O adaptador OpenSnitch consulta somente `opensnitchd.service` com `systemctl`; serviço ativo não atesta o estado das regras ou a eficácia do filtro.

O adaptador Pacman usa `pacman --color=never -Qkk`, sem elevação e sem operações de escrita. Avisos do Pacman sobre arquivos ou metadados geram aviso para revisão, nunca ameaça automática; a cobertura depende do acesso e dos metadados mtree disponíveis.

Detectar ausências antes da auditoria e apresentar uma oferta agrupada, permitindo selecionar pacotes. Mostrar origem, comando e privilégios, com resposta padrão negativa. UFW e SS usam caminhos absolutos em `/usr/bin`; quando ausentes, a instalação consentida utiliza `/usr/bin/pacman -S --needed` com os pacotes `ufw` ou `iproute2`, sem `-Sy` ou `--noconfirm`, preservando a confirmação do Pacman. A saída do processo de instalação é transmitida ao terminal e armazenada no relatório com estado, duração, PID e código de saída. Não habilita serviços nem altera configurações após instalar. Recusa ou falha registra a verificação como ignorada e torna a cobertura parcial explícita.

`security --doctor` é somente leitura e procura executáveis no `PATH`, exibindo o caminho ou o pacote Arch associado. Ainda não verifica permissões de auditoria, serviços ou pacotes instalados. Os adaptadores UFW e SS oferecem instalação consentida para `ufw` e `iproute2`; os demais devem seguir o mesmo fluxo quando forem integrados. `--non-interactive` desativa perguntas e instalações, usando somente privilégios já disponíveis sem interação.

## Configuração

Adotar TOML e valores padrão incorporados ao binário. Respeitar XDG, com configuração em `~/.config/simplesecurity/config.toml`, relatórios em `~/.local/state/simplesecurity/reports/` e cache em `~/.cache/simplesecurity/` quando as variáveis correspondentes não estiverem definidas.

Argumentos da CLI prevalecem sobre o arquivo do usuário, que prevalece sobre os padrões internos. Configurações nativas das ferramentas permanecem independentes e seus limites são respeitados. Opções não suportadas ou conflitos devem ser explicados, sem sobrescrever configurações do sistema.

Oferecer `--config-init` sem sobrescrita, `--config-show` para consultar valores efetivos e `--config-check` para validar. Configuração inválida impede iniciar a auditoria.

Cada ferramenta terá seção própria com `enabled`. Expor opções suportadas e validadas, incluindo diretório de assinaturas para leitura e caminhos/exclusões do ClamAV, concorrência, detalhes do Pacman, saída do UFW, escopo do SS e janela do Journalctl. Não oferecer argumentos arbitrários perigosos. Testar cada configuração em ambiente temporário isolado.

## ClamAV

O cliente ClamAV enumera arquivos em listas temporárias privadas e limita processos `clamdscan` a `clamav.threads` (1–64). Se a unidade Arch estiver inativa ou falha, inspeciona o socket configurado sem conectar. Se ele existir, tenta o daemon configurado; se não existir, inicia um `clamd` próprio em primeiro plano com configuração e socket privados e aguarda resposta PING por até 120 segundos. O app solicita SIGTERM somente ao processo filho que criou, aguarda encerramento e limpa o diretório após os workers, falhas ou interrupções tratáveis. Não inicia nem para explicitamente a unidade compartilhada. Socket activation ainda pode iniciar o serviço quando um cliente se conecta.

O inventário local ignora arquivos não regulares, symlinks, exclusões e montagens identificadas por `mountinfo` e `st_dev`. Erros de enumeração são registrados como cobertura incompleta. Em terminal interativo, um subprocesso `sudo -v` confirma a autorização antes dos scanners; os processos de varredura usam `sudo -n`, evitando prompts concorrentes. Sem TTY, não há prompt e o scanner registra a falha de elevação. Cada processo tem estado, PID, duração, código, erro e arquivos próprios de stdout/stderr no relatório. O limite do cliente é imposto; o daemon pode processar menos tarefas conforme seu `MaxThreads`, que não é lido nem alterado.

A configuração privada aceita apenas `DatabaseDirectory`, `MaxScanSize` e `LogTime` como diretivas de análise ou log nativas; substitui as diretivas de infraestrutura listadas no relatório e rejeita outras diretivas ativas, incluindo `VirusEvent`. Isso identifica conflitos em vez de ignorá-los. TCP configurado, socket ambíguo, configuração inacessível e permissões insuficientes bloqueiam o fallback. Se systemd não responder, o app verifica o socket nativo e inicia um daemon privado se ele estiver ausente; a falha de consulta continua como erro no relatório. Uma VM Arch descartável é necessária para validar systemd, socket activation, sudo e assinaturas reais. SIGKILL ou falhas do sistema podem impedir a limpeza.

Medir progresso por arquivos processados sobre arquivos enumerados quando houver denominador confiável. Durante enumeração ou sem medida confiável, mostrar atividade. Não confundir quantidade de solicitações com número garantido de threads internas.

## Assinaturas

`security --tool freshclam` consulta a versão e os horários locais dos arquivos de assinatura, sem rede ou escrita. O caminho padrão é `/var/lib/clamav`, configurável por `[clamav].signature_directory`; após 48 horas sem atualização local, exibir aviso. Essa verificação não valida assinatura digital nem compara com o servidor. `--update-only` está implementado como ação explícita e usa `/usr/bin/freshclam` sem `--daemon`, respeitando as configurações nativas do FreshClam. Somente o subprocesso pede privilégio e o modo não interativo usa `sudo -n`. A atualização pode usar a rede e alterar arquivos no diretório de assinaturas; o programa não edita arquivos de configuração.

O limite fixo de aviso após 48 horas, a inspeção local e a atualização avulsa estão implementados. Continua pendente oferecer atualização após detectar base antiga/ausente e, depois de confirmação, seguir para a varredura. Sem base utilizável, ignorar a varredura e registrar auditoria incompleta. Antes de combinar atualização e varredura, verificar atualização em andamento para evitar concorrência. Idade local não comprova atualidade em relação ao servidor.

## Relatórios e acompanhamento

Cada execução terá diretório privado com `report.json` estruturado e arquivos laterais para stdout e stderr completos. O manifesto é atualizado atomicamente após o início e o término de cada etapa; saídas binárias são preservadas sem conversão no arquivo. Falhas de disco, energia e `SIGKILL` limitam essa garantia. Na CLI, a memória de trabalho para ler os artefatos é limitada, e o manifesto mantém uma entrada por achado. Os caminhos são `$XDG_STATE_HOME/simplesecurity/reports/` ou `~/.local/state/simplesecurity/reports/`; diretórios usam `0700` e arquivos `0600` no Linux.

Registrar estados, PID, início, término, duração, stdout, stderr, retorno e motivos de falha. CPU e memória podem ser amostradas quando mensuráveis, identificando limites de visibilidade e sem inventar dados. Todo acompanhamento fica local, sem transmissão externa.

O Journalctl consulta o journal do sistema filtrando facilities `auth` e `authpriv`; usa 24 horas por padrão e no mínimo sete dias no perfil completo. `[journalctl].since_hours` personaliza a janela, e valores maiores que sete dias são mantidos no perfil completo. O subprocesso solicita elevação para tentar acessar os registros disponíveis; a aplicação principal não roda como root. Retenção, permissões e configuração do journal limitam a cobertura. Eventos são evidências, sem classificação automática como ameaça. Os relatórios podem conter dados pessoais e exigem revisão antes de compartilhamento. Preservar histórico até remoção explícita.

`--report` exibe o relatório mais recente gerado pelas auditorias implementadas. `--reports` para histórico e `--report --json` para saída estruturada permanecem planejados. Ferramentas implementadas podem ser selecionadas juntas repetindo `--tool`; são executadas sequencialmente na ordem selecionada e usam um relatório. Dependências ausentes ou instalações recusadas são marcadas como ignoradas, sem impedir as verificações independentes seguintes. Ferramentas pendentes continuam rejeitadas antes da criação do relatório. O perfil `--network` inclui UFW, OpenSnitch, SS e Systemctl.

| Código | Resultado |
| --- | --- |
| 0 | Conclusão sem achados |
| 1 | Avisos |
| 2 | Erro, configuração inválida ou cobertura incompleta |
| 3 | Detecção de ameaça, sem execução incompleta |
| 4 | Detecção de ameaça com execução incompleta |
| 130 | Interrupção pelo usuário |
| 143 | Encerramento por SIGTERM |

Interrupções prevalecem. Fora delas, uma ameaça com falhas ou cobertura parcial usa código 4; ameaça sem incompletude usa 3. Erro ou cobertura incompleta sem ameaça usa 2; avisos sem erro usam 1. O executor e o modelo de relatório implementam essa precedência, incluindo 130 para SIGINT e 143 para SIGTERM. O relatório conserva estados individuais. Detecção não equivale a confirmação de invasão.

## Distribuição e manutenção

Usar pacote `simplesecurity`, executável `security`, Rust e Cargo, licença MIT, Semantic Versioning e primeira versão `0.1.0`, inicialmente em Arch Linux x86_64. Versionar `Cargo.lock`. Distribuir código-fonte e posteriormente binário com checksum SHA-256 e assinatura. PKGBUILD e AUR são evolução futura.

Após implementação, validar instalação por `cargo install --path . --locked`. Publicações e atualização do aplicativo são manuais. Não criar workflows, branches ou enviar ao remoto neste ambiente. Commits locais são permitidos.

Planejar interface em português e inglês com detecção do idioma do sistema e identificadores em inglês. Usar TDD simples, `cargo test`, rustfmt e Clippy. Automatizar testes com diretórios temporários, configurações fictícias e executáveis simulados, sem modificar a máquina do usuário. Impedir auditorias simultâneas do mesmo usuário com bloqueio liberado ao encerrar e oferecer cancelamento e limites de tempo configuráveis.

## Referências

- [Pacotes oficiais do Arch](https://archlinux.org/packages/)
- [Manual do UFW no Arch](https://man.archlinux.org/man/ufw.8.en)
- [UFW no ArchWiki: consulta de estado e limites do relatório](https://wiki.archlinux.org/title/Ufw)
- [Manual do `ss(8)` no Arch](https://man.archlinux.org/man/ss.8)
- [Manual do Pacman no Arch](https://man.archlinux.org/man/pacman.8.en)
- [Manual do `ss(8)`](https://man7.org/linux/man-pages/man8/ss.8.html)
- [Documentação do systemd: systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html), [loginctl](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html) e [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [OpenSnitch: manual de serviço](https://github.com/evilsocket/opensnitch/wiki/FAQs)
- [Varredura ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html)
- [Protocolo clamd](https://docs.clamav.net/manual/Usage/ClamdProtocol.html)
- [Assinaturas ClamAV](https://docs.clamav.net/manual/Usage/SignatureManagement.html)
- [Padrão XDG](https://specifications.freedesktop.org/basedir/latest/)
- [Cargo install](https://doc.rust-lang.org/cargo/commands/cargo-install.html)
- [Semantic Versioning](https://semver.org/lang/pt-BR/)

O desenvolvimento seguirá o ciclo de Docker descartável, TDD, comprovação de comportamento e commits locais definido no [plano de implementação](PLANO.md). Testes e aplicação não serão executados contra o host durante o desenvolvimento.
