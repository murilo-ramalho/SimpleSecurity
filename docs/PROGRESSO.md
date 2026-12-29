# Progresso do desenvolvimento

## Ambiente de desenvolvimento

Entrega inicial de `.gitignore`, `.dockerignore`, Dockerfile Arch com Rust, runner local e documentação. O código-fonte é copiado para a imagem sem `.git` e dados locais. O runner configura execução descartável sem montagens do host.

Verificações realizadas nesta entrega incluem `bash -n scripts/dev.sh docker/entrypoint.sh`, `git diff --check` e consulta das regras de ignore. A sintaxe dos scripts foi aprovada.

A tentativa de `scripts/dev.sh smoke` encerrou com erro claro de daemon Docker indisponível ou acesso negado. `docker pull archlinux:base-devel` também encontrou acesso negado ao socket e `sudo -n docker pull archlinux:base-devel` exigiu senha. Não foi possível construir ou executar a imagem neste ambiente. Nenhum teste Rust ou aplicação foi executado no host. A validação em container permanece pendente até haver acesso ao daemon.

O assunto do commit desta entrega é `build: add disposable docker development environment`. A fase zero continua parcial, pois ainda faltam validação real da imagem e pacote Rust mínimo.

## Validação do acesso e da toolchain

O grupo Docker foi concedido ao usuário. A sessão antiga permaneceu sem esse grupo, mas `newgrp docker` permitiu acessar o daemon 29.10.2. O build e `scripts/dev.sh smoke` passaram nessa subsessão, sem executar binários Rust no host.

Foi usada a base `archlinux@sha256:77c25013573c376b92eb96021aa0e2920d7430c0cb81c44dcfe98838d4b05b4a`. Rust e Cargo informaram versão 1.100.1. O teste comprovou usuário comum, ausência de `.git` e socket Docker no container, estado temporário gravável e compilação e execução de um programa mínimo, terminando com `toolchain smoke passed`.

A primeira tentativa revelou `/tmp` sem permissão de execução. O runner passou a declarar `exec` nesse tmpfs para permitir executar testes e binários compilados. O Dockerfile recebeu digest padrão válido para eliminar o aviso de argumento vazio. O novo build e smoke test passaram. Sintaxe Bash e diff foram verificados. A fase zero recebeu seu pacote Rust mínimo, testes iniciais e demonstração.

O assunto do commit desta validação é `fix: validate disposable docker toolchain execution`.

## Fase zero e primeiro comportamento da aplicação

Foi criado o pacote Rust `simplesecurity` com binário `security`, sem dependências externas. A CLI inicial apresenta ajuda ao receber `--help`, `-h` ou nenhum argumento e retorna código 2 para opções desconhecidas ou argumentos extras depois da ajuda. A saída deixa claro que os comandos de auditoria ainda não estão implementados.

Ciclo TDD: os três testes iniciais foram executados antes da implementação e falharam pelas razões esperadas. Após a implementação, foram adicionados dois testes de regressão e toda a suíte passou no Docker descartável. No Docker: `scripts/dev.sh build`, `scripts/dev.sh check`, `scripts/dev.sh run --help` e `scripts/dev.sh run` passaram. O check executou `cargo fmt --check`, `cargo clippy --offline --locked --all-targets -- -D warnings` e `cargo test --offline --locked`. Os cinco testes passaram. O container executou como usuário comum, sem rede, volumes, `.git` ou socket Docker.

Limite atual: ainda não existem comandos de auditoria. Os argumentos e resultados testados cobrem somente a CLI de ajuda inicial. O comportamento de ferramentas, permissões e sistema permanece por implementar e verificar.


## Fase 1 concluída: configuração e perfis

Testes escritos primeiro para TOML padrão e inválido, criação sem sobrescrita, permissões privadas, caminho XDG, precedência da CLI, perfis, seleção de ferramentas e diretórios, e validação numérica. Antes da implementação, oito testes falharam em opções e ações de configuração ausentes. O código passou a oferecer configuração TOML, padrões, geração segura, validação, perfis e prévia da seleção. Os 20 testes da CLI e configuração passaram no Docker descartável; a fase permanece documentada como concluída.

## Fase 2 concluída: executor sequencial

Foram adicionados `src/runner.rs` e `src/lib.rs` para executar comandos em sequência sem shell, capturar stdout e stderr simultaneamente, registrar PID e duração, classificar sucesso/falha/erro/timeout/interrupção, aplicar timeout e cancelar o grupo de processos. A elevação é opcional por tarefa e usa um wrapper configurável; os testes usam um wrapper fictício e subprocessos controlados. O observador recebe eventos de início e término para a futura interface de atividade.

Os 12 testes do executor cobrem saída simultânea extensa, códigos de saída, continuidade após falha, comando ausente, timeout, cancelamento, tarefas pendentes, elevação simulada, argumentos separados e eventos do observador. O ciclo TDD começou com a falha esperada por falta do módulo `runner`; a implementação foi corrigida e a imagem Docker reconstruída antes da validação final.

A validação foi executada em Docker descartável. `scripts/dev.sh fmt`, `scripts/dev.sh build`, `scripts/dev.sh check` e `scripts/dev.sh run --help` passaram; `check` aprovou formatação, Clippy com warnings negados e os 32 testes (15 de configuração, 5 de ajuda e 12 do executor). `security --help` terminou com código 0 e mostrou as opções existentes. Durante a tentativa inicial, a imagem antiga não continha a correção mais recente; ela foi reconstruída e a sequência inteira passou. Nenhum teste ou execução foi feito no host.

O executor ainda não está conectado aos comandos de auditoria. O assunto do commit local desta entrega é `feat: add sequential process runner`.

Limitação conhecida: o executor armazena stdout e stderr integralmente em memória. A integração com o relatório deverá gravar a saída incrementalmente antes de ser usada por verificações que produzam grandes volumes de texto.

## Fase 3 concluída: relatórios e resumo

O módulo `src/report.rs` cria relatórios sob `XDG_STATE_HOME/simplesecurity/reports` ou `$HOME/.local/state/simplesecurity/reports`. Diretórios usam `0700`, manifestos e saídas `0600`. Cada execução recebe um identificador único, um manifesto `report.json` atualizado por substituição atômica e arquivos binários separados para stdout/stderr. Resultados de falha e interrupção também são gravados; etapas pendentes em execução interrompida ficam identificadas. A leitura do relatório mais recente valida manifestos e caminhos laterais, e escapa controles do terminal.

O resumo não converte avisos em ameaças. Ele distingue ameaças, avisos, erros, verificações concluídas, ignoradas e interrompidas. Os códigos implementados seguem `docs/DECISOES.md`: 0 limpo, 1 aviso, 2 erro ou incompletude, 3 ameaça completa, 4 ameaça com incompletude, 130 SIGINT e 143 SIGTERM. Interrupção tem precedência.

Ciclo TDD: testes iniciais falharam pela ausência do módulo e do método de execução sequencial com relatório. A implementação acrescentou leitura `security --report`, persistência incremental por etapa, execução simulada com continuação após falha e cancelamento do processo atual. A suíte final contém 50 testes: 15 de configuração, 5 de ajuda, 5 de CLI para relatório, 12 de relatórios e 13 do executor. `scripts/dev.sh fmt`, `scripts/dev.sh build`, `scripts/dev.sh check` e `scripts/dev.sh run --report` passaram em Docker; `check` aprovou rustfmt, Clippy sem warnings e todos os testes. A CLI imprimiu `No reports found.` e encerrou com código 0 no container limpo.

Limite: embora o relatório preserve exatamente os bytes dos artefatos de cada etapa, o executor ainda acumula a saída do processo em memória antes de persistir. A CLI já consulta relatórios, mas os comandos de auditoria ainda não estão conectados ao executor, então o uso normal do binário ainda não cria relatórios.

## Fase 4 em andamento: diagnóstico de dependências

Foi adicionado `security --doctor`, com filtros por `--tool`, `--network` e perfil. Ele consulta o `PATH` local, confirma que cada executável é arquivo e executável no Linux, exibe o caminho encontrado ou identifica os nomes ausentes e pacotes associados no Arch. O catálogo inclui ferramentas dos pacotes `clamav`, `rkhunter`, `lynis`, `pacman`, `ufw`, `opensnitch`, `iproute2` e `systemd`. Os pacotes foram conferidos no catálogo oficial do Arch e os comandos consultados nos manuais oficiais do UFW, systemd, `ss` e Pacman.

O comando é diagnóstico e somente leitura: não chama `pacman`, não verifica permissões de auditoria nem o estado dos serviços. A saída pode mostrar um comando manual de instalação, mas nenhuma instalação é iniciada. A oferta interativa e os adaptadores de auditoria seguem pendentes; `security` ainda não executa as ferramentas.

Ciclo TDD: três testes de CLI e dois testes de busca em `PATH` foram escritos primeiro; a primeira execução falhou porque a opção ainda não existia. Após a implementação, `scripts/dev.sh fmt`, `scripts/dev.sh build` e `scripts/dev.sh check` passaram em Docker descartável. O check aprovou rustfmt, Clippy com warnings negados e 55 testes (15 de configuração, 5 de ajuda, 5 de relatório no CLI, 3 de doctor, 12 de relatório, 13 do executor e 2 unitários de dependências). `scripts/dev.sh run --doctor --network` também foi executado no container Arch: detectou UFW e OpenSnitch ausentes, encontrou `ss` e `systemctl` e não instalou pacotes. `git diff --check` passou.

Limite: o container não executa systemd completo e não comprova estados de serviços ou permissões reais do host. O `--doctor` verifica apenas executáveis e sugere pacotes do Arch, independentemente da distribuição onde for chamado.

## Fase 4: primeiro adaptador de auditoria — UFW

Foi implementado `security --tool ufw` como primeiro adaptador ligado ao executor e aos relatórios. A consulta usa `/usr/bin/ufw status verbose`, com privilégio solicitado apenas ao subprocesso; os caminhos absolutos para UFW, Pacman e sudo evitam resolução por um `PATH` controlado pelo usuário em tarefas elevadas. A classificação trata `active` como sem achado, `inactive` e estados desconhecidos como avisos, e não transforma saída de um processo que falhou em resultado de auditoria.

Quando o pacote `ufw` falta, a instalação só é proposta em terminal interativo e exige resposta afirmativa. A resposta vazia ou negativa não instala. O comando fixo é `/usr/bin/pacman -S --needed ufw`, sem atualização isolada de sincronização nem `--noconfirm`; o próprio Pacman ainda pode pedir confirmação. Em modo não interativo, recusa, ausência de Pacman ou falha de instalação, o relatório registra a etapa UFW como ignorada. Interrupções são salvas como interrupção. Seleções com ferramentas ainda não implementadas são recusadas para impedir uma auditoria incompleta sem aviso.

Ciclo TDD: os testes da CLI foram adicionados antes da implementação e falharam inicialmente por a execução UFW ainda não existir. Testes de regressão também falharam primeiro porque a execução interativa não capturava a saída e porque a validação do relatório não permitia executar verificações depois de ignorar a instalação opcional. O executor passou a transmitir stdout/stderr ao terminal e a guardar os mesmos bytes para o relatório; a sequência do relatório agora valida apenas verificações ainda pendentes; o processo de instalação é registrado com PID, duração e código. A suíte final contém 68 testes: 10 unitários da aplicação, 15 de configuração/CLI, 3 de dependências, 5 de ajuda, 5 de relatórios na CLI, 3 de UFW na CLI, 13 de relatório e 14 do executor. `scripts/dev.sh fmt`, `scripts/dev.sh build` e `scripts/dev.sh check` passaram em Docker descartável; o check incluiu rustfmt, Clippy com warnings negados e todos os testes. `scripts/dev.sh run --tool ufw --non-interactive` também executou no container Arch sem UFW: salvou relatório, marcou instalação e consulta como ignoradas e retornou o código 2 esperado. `git diff --check` passou.

Limites desta etapa: o container não contém UFW, sudo com política configurada nem systemd do host. Portanto, não houve instalação real, consulta interativa privilegiada nem validação em Arch instalado com UFW. A recusa foi coberta pela função de confirmação; a falha do gerenciador foi simulada com executável temporário. Nenhuma ferramenta foi instalada no computador do usuário.

## Fase 4: adaptador SS

Foi implementado `security --tool ss` para executar `/usr/bin/ss -H -a -n -t -u -p` sem elevação. A consulta inclui sockets TCP e UDP em escuta e não escuta, mantém portas numéricas e registra nomes de processos quando visíveis ao usuário. A saída é preservada no relatório; nenhuma porta ou conexão é automaticamente classificada como ameaça. Se `ss` estiver ausente, a instalação consentida usa o pacote Arch `iproute2` com `pacman -S --needed`. A etapa de instalação só aparece no relatório quando ela é necessária, evitando que uma dependência já presente transforme uma auditoria limpa em incompleta.

Ciclo TDD: os testes iniciais da CLI falharam porque SS ainda era recusado; após a implementação, um teste revelou que registrar instalação desnecessária como ignorada causava código de saída 2. O relatório passou a incluir a etapa de instalação somente se a dependência faltar. A suíte contém 71 testes: 11 unitários, 15 de configuração, 3 de dependências, 5 de ajuda, 5 de relatório na CLI, 2 de SS na CLI, 3 de UFW na CLI, 13 de relatório e 14 do executor. `scripts/dev.sh fmt`, `scripts/dev.sh build` e `scripts/dev.sh check` passaram no Docker descartável; `check` inclui Clippy sem warnings e a suíte completa. A execução `scripts/dev.sh run --tool ss --non-interactive` no container Arch terminou com código 0 e relatório `completed=1`, `skipped=0`.

Limites: a execução usa apenas os sockets do namespace de rede descartável e não valida a rede do host. `-p` mostra processos conforme as permissões do usuário; uma verificação completa de processos pertencentes a outros usuários não foi testada.

## Fase 4: sequência combinada UFW e SS

Foi integrado um coordenador para executar ambas as ferramentas em uma invocação, na ordem de `--tool`, registrando etapas e resultados em um relatório. A preparação de dependências também segue essa ordem. Se uma ferramenta não estiver instalada e a execução for não interativa, a instalação e essa verificação ficam como ignoradas; a ferramenta selecionada depois ainda é executada. Ferramentas ainda não implementadas continuam rejeitadas antes de criar relatório. Naquele ponto, `--network` ainda aguardava os adaptadores OpenSnitch e Systemctl, adicionados no incremento seguinte.

Ciclo TDD: o teste integrado foi escrito primeiro e falhou porque a CLI ainda recusava duas ferramentas implementadas. Após o coordenador, `scripts/dev.sh fmt`, `scripts/dev.sh build` e `scripts/dev.sh check` passaram em Docker descartável, incluindo rustfmt, Clippy com warnings negados e 71 testes. O teste combinado confirma que SS completa antes das etapas UFW ignoradas e que há um único diretório de relatório. `scripts/dev.sh run --tool ss --tool ufw --non-interactive` executou no container Arch descartável: SS completou, UFW e sua instalação foram ignorados, o resumo indicou `completed=1` e `skipped=2`, e o código de saída 2 marcou cobertura incompleta. `git diff --check` passou.

Limites: o container não tem UFW instalado, então a consulta real de status e o fluxo de instalação não foram exercitados; a suíte valida a ausência sem instalar pacotes. SS observou apenas a rede do container. Essa combinação não representa uma auditoria completa do perfil de rede nem do host.

## Fase 4: OpenSnitch e Systemctl

Foram integrados dois adaptadores somente de leitura. OpenSnitch consulta `opensnitchd.service` com `systemctl show`, classificando estado ativo como sem achado e estado inativo ou unidade ausente como aviso; isso não valida regras nem comprova a eficácia do firewall de saída. Systemctl lista unidades de serviço ativas sem pager e sem elevação; os nomes e estados são guardados no relatório, sem tratar serviço ativo como suspeito. `--network` agora aceita e executa UFW, OpenSnitch, SS e Systemctl sequencialmente.

Ciclo TDD: o novo teste do perfil `--network` falhou antes da implementação porque a CLI rejeitava OpenSnitch e Systemctl. Após os adaptadores e a ampliação da seleção suportada, `scripts/dev.sh fmt`, `scripts/dev.sh build` e `scripts/dev.sh check` passaram no Docker descartável. Foram aprovados 78 testes: 17 unitários, 15 de configuração, 3 de dependências, 5 de ajuda, 1 de rede, 5 de relatório na CLI, 2 de SS, 3 de UFW, 13 de relatório e 14 do executor.

A demonstração `scripts/dev.sh run --network --non-interactive` terminou com código 2 e um relatório: SS completou; instalações e consultas UFW/OpenSnitch foram ignoradas por falta dos pacotes; Systemctl registrou falha porque o container não tem systemd como PID 1. O resumo foi `threats=0, warnings=0, errors=1, completed=1, skipped=4, interrupted=0`. A documentação do comando e limitações foi atualizada. O manual oficial do systemd e a lista de arquivos do pacote Arch OpenSnitch foram consultados.

Limites: esta execução demonstra a sequência e a persistência parcial, não os serviços/firewall do host. Ainda é necessária uma VM Arch descartável com systemd e os pacotes presentes para verificar unidade ativa/inativa e consulta real do UFW/OpenSnitch.

## Fase 4: Loginctl e Journalctl

Foram integrados `loginctl --no-pager --no-legend list-sessions` e uma consulta do journal do sistema limitada às facilities `auth,authpriv`, com formato `short-iso` e janela `--since`. Loginctl roda sem elevação e registra sessões visíveis sem classificá-las como ameaças. Journalctl usa 24 horas por padrão; `--full` amplia a janela para pelo menos sete dias, respeitando configurações maiores em `[journalctl].since_hours`. Somente o subprocesso de Journalctl solicita privilégios. Eventos do journal são evidências e não viram achados automaticamente.

Ciclo TDD: `tests/cli_auth.rs` foi escrito primeiro e falhou quando Loginctl e Journalctl ainda não eram aceitos pela CLI. Após os adaptadores, os testes cobriram os argumentos fixos e privilégio, janela padrão e personalizada, mínimo do perfil completo, registro sem classificação automática e relatório da CLI. `scripts/dev.sh fmt`, `scripts/dev.sh build` e `scripts/dev.sh check` passaram em Docker descartável. O check aprovou rustfmt, Clippy com warnings negados e 84 testes automatizados.

A demonstração controlada `scripts/dev.sh run --tool loginctl --tool journalctl --non-interactive` salvou relatório e retornou código 2: Loginctl falhou porque o container não executa systemd como PID 1; Journalctl não conseguiu elevar privilégios porque o container bloqueia ganho de privilégios. O relatório registrou ambas as falhas sem apagar resultados e sem acesso a sessões ou logs do host. `git diff --check` foi verificado.

Limites: a execução confirma o tratamento de falhas e a persistência no container, não a leitura de sessões/logs reais de um Arch instalado. A consulta depende de systemd-logind, facilities presentes, retenção do journal e acesso administrativo disponível. As opções `list-sessions`, `--facility`, `--since`, `--system` e `--no-pager` foram conferidas nos manuais oficiais do systemd e do Arch.

## Fase 4: verificação de integridade do Pacman

Foi integrado `pacman --color=never -Qkk` para verificar arquivos de todos os pacotes instalados. A chamada é somente de leitura e executa como usuário comum. Avisos da ferramenta sobre divergências ou arquivos inacessíveis são resumidos como avisos e mantidos no relatório; não são classificados como ameaças. A opção `-Qkk` habilita comparação detalhada de permissões, tamanhos e horários quando o pacote oferece metadados mtree.

Ciclo TDD: `tests/cli_pacman.rs` foi escrito primeiro e a execução em Docker falhou como esperado, pois a CLI ainda recusava Pacman. Após a integração, os testes unitários cobrem comando e ausência de elevação, aviso sem promoção a ameaça, saída limpa e aviso acompanhado de retorno não zero. A integração da CLI executa o Pacman disponível na imagem Arch descartável e verifica o resumo e a persistência do relatório. `scripts/dev.sh check` aprovou rustfmt, Clippy com warnings negados e 88 testes.

A execução controlada `scripts/dev.sh run --tool pacman --non-interactive` salvou relatório e retornou código 2 com `threats=0, warnings=1, errors=1, completed=0`. O container de desenvolvimento remove documentação e caches ao preparar a imagem, então o Pacman relatou arquivos ausentes e divergências de metadados e encerrou com falha. O relatório preservou o aviso e a falha sem classificá-los como ameaça.

Limites: a validação no container cobre a execução somente de leitura contra o banco de pacotes e arquivos da imagem descartável; não cobre um sistema instalado ou arquivos do host. Os avisos observados são consequências da imagem de teste enxuta e não dizem nada sobre o host. A cobertura real depende dos metadados do pacote e das permissões do usuário. O comando e as opções `-Q`/`-k` foram conferidos no [manual do Pacman no Arch](https://man.archlinux.org/man/pacman.8.en).

## Fase 5: status local do FreshClam

Foi integrada a consulta `security --tool freshclam`: executa `freshclam --version` sem elevação, rede ou escrita e estima a idade local pelos timestamps de arquivos `.cvd`/`.cld` em `[clamav].signature_directory` (padrão `/var/lib/clamav`). Diretório ausente, sem bases ou com arquivos mais antigos que 48 horas gera aviso, não ameaça. A opção de caminho é validada como absoluta, aparece na configuração/`--plan` e não altera `freshclam.conf` ou `clamd.conf`. O Docker de desenvolvimento instala o pacote oficial `clamav` para testar a CLI real.

Ciclo TDD: `tests/cli_freshclam.rs` foi escrito primeiro; o teste falhou porque a configuração ainda não reconhecia `signature_directory`. Após a implementação, os testes cobrem comando sem privilégios, assinatura recente, base vazia/ausente, limite de idade, configuração personalizada e rejeição de caminho relativo. `scripts/dev.sh check` passou com rustfmt, Clippy sem warnings e 94 testes.

A demonstração `scripts/dev.sh run --tool freshclam --non-interactive` no Docker retornou código 1 e relatório `threats=0, warnings=1, errors=0, completed=1`: `freshclam --version` completou, mas a imagem descartável não tem arquivos de assinaturas em `/var/lib/clamav`. Isso confirma o aviso de base ausente sem tentar baixar dados.

Limites: a idade é uma estimativa pelos horários de modificação, não valida assinatura digital nem consulta servidores para confirmar atualidade. Não houve atualização de assinaturas nem varredura ClamAV; essas ações permanecem pendentes e devem ser explícitas. O comportamento foi conferido nos manuais oficiais do [FreshClam](https://man.archlinux.org/man/extra/clamav/freshclam.1.en), da [configuração FreshClam](https://man.archlinux.org/man/freshclam.conf.5.en) e da [gestão de assinaturas ClamAV](https://docs.clamav.net/manual/Usage/SignatureManagement.html).

## Fase 5: atualização explícita das assinaturas

Foi implementado `security --update-only`. A ação executa `/usr/bin/freshclam` uma vez, sem `--daemon`, usando a configuração nativa do FreshClam. O programa não altera `freshclam.conf`, não inicia o scanner ClamAV e grava o resultado no relatório mesmo quando a elevação falha. Somente o subprocesso pede privilégios; `--non-interactive` usa `sudo -n`, enquanto a execução interativa transmite a solicitação do sudo ao terminal. A opção aceita no máximo `--tool freshclam` e conflita com perfis, caminho de varredura, threads e outras ações isoladas.

Ciclo TDD: os testes de CLI foram escritos primeiro e falharam com a opção ainda desconhecida. A suíte final passou em Docker descartável com rustfmt, Clippy com warnings negados e 99 testes automatizados, incluindo rejeição de ferramentas incompatíveis, relatório de falha de privilégio, argumentos FreshClam e wrapper não interativo simulado. `scripts/dev.sh run --help` mostrou a nova opção. `scripts/dev.sh run --update-only --non-interactive` criou um relatório no container e retornou código 2: a camada `no-new-privileges` impediu sudo, portanto FreshClam não chegou a executar e nenhuma atualização foi tentada. O container não tinha rede e não tocou no host. `git diff --check` foi executado após a revisão.

Limites: a demonstração não confirma uma atualização contra os servidores ClamAV nem comportamento de elevação em um Arch instalado; essa etapa requer teste manual, explícito e em ambiente descartável com privilégios e rede autorizados. A atualização é avulsa; ainda falta impedir concorrência com um FreshClam daemon já ativo antes de integrar atualização ao fluxo da varredura ClamAV.

## Fase 5: primeiro cliente de varredura ClamAV

Foi integrado `security --tool clamav` com inventário local dos caminhos configurados, lista temporária privada (`0600`) e limpeza por RAII. A enumeração inclui somente arquivos regulares, aplica exclusões, evita links simbólicos e não atravessa montagens internas; falhas de acesso e nomes que não cabem no formato de lista são registradas como cobertura incompleta. A varredura usa `clamdscan --multiscan --fdpass --infected --file-list`, pede elevação apenas ao subprocesso e classifica linhas `FOUND` com código de saída 1 como detecções que precisam de revisão.

O adaptador atual reutiliza exclusivamente um daemon ClamAV já configurado e ativo. Ele não inicia nem encerra daemon, não modifica configurações e não altera arquivos detectados. `--threads N`/`clamav.threads` é registrado, mas ainda não controla a concorrência: `clamdscan --multiscan` usa `MaxThreads` do daemon, que o cliente não conhece nem altera; o relatório apresenta essa limitação. O relatório de cobertura também explicita arquivos ou raízes inacessíveis. O inventário roda sem elevação; por isso, diretórios que o usuário não consegue listar, como partes do perfil completo sob `/root`, podem ficar incompletos.

Os testes cobrem opções seguras do comando, execução interativa/não interativa, caminhos configurados, perfil completo, exclusões, montagens, symlinks, arquivos regulares, caminhos ausentes, permissões e remoção da lista temporária, classificação de detecções e integração do relatório. `scripts/dev.sh build` e `scripts/dev.sh check` passaram no Docker descartável; `check` aprovou `cargo fmt --check`, Clippy com warnings negados e 113 testes automatizados.

A execução controlada `scripts/dev.sh run --tool clamav --threads 2 --path /tmp --non-interactive` enumerou 722 arquivos dentro do container, criou relatório completo e registrou um aviso de limite de threads e erro na elevação. A proteção `no-new-privileges` impediu `sudo` de iniciar o scanner; portanto, o daemon e uma varredura real não foram testados. A imagem era sem rede, sem privilégios, sem montagens e sem acesso ao host. `git diff --check` foi verificado após a revisão.

As opções foram conferidas na [documentação oficial de varredura do ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html), no [manual clamdscan do Arch](https://man.archlinux.org/man/clamdscan.1.en) e no [protocolo do ClamD](https://docs.clamav.net/manual/Usage/ClamdProtocol.html). A próxima etapa é aplicar concorrência limitada pelo cliente e gerenciar o ciclo de vida do daemon sem afetar processos preexistentes. Uma VM Arch descartável ainda é necessária para comprovar permissões, socket, daemon, assinaturas e detecções reais.

## Fase 5: concorrência limitada do cliente ClamAV

O inventário agora é dividido round-robin em lotes equilibrados, cada um salvo em lista temporária `0600` com limpeza automática. O executor usa um pool de processos limitado pelo valor configurado, reduzido ao número de arquivos e limitado a 64 por validação. Cada worker executa `clamdscan --fdpass --infected --file-list` sem `--multiscan`, mantendo o limite do lado cliente em vez de delegar a quantidade de solicitações ao `MaxThreads` do daemon. Outros clientes e a capacidade menor do daemon ainda podem reduzir o paralelismo efetivo.

Os relatórios continuam mostrando uma verificação ClamAV lógica e registram subprocessos separados: nome, estado, PID, duração, código de saída, erro e arquivos privados de stdout/stderr. Detecções em um worker são preservadas mesmo quando outro falha, e a verificação fica incompleta. Em TTY interativo, `sudo -v` valida autorização uma vez antes dos workers; todos os scanners usam `sudo -n`. Sem TTY, não há prompt. Se o preflight falhar, nenhum worker scanner é iniciado.

Ciclo TDD: os testes para o pool e para as listas de worker foram escritos primeiro; o check inicial falhou pela ausência de `run_bounded_parallel`. Depois da implementação, os testes verificam concorrência observada máxima, distribuição sem perdas, permissões e limpeza dos lotes, limite de 64, telemetria por processo, detecção parcial, falha do preflight sem iniciar scanner e rejeição do limite na configuração e na CLI. `scripts/dev.sh build` e `scripts/dev.sh check` passaram no Docker descartável; rustfmt, Clippy com warnings negados e 118 testes foram aprovados.

A execução controlada `scripts/dev.sh run --tool clamav --threads 2 --path /tmp --non-interactive` enumerou 736 arquivos no container e criou dois workers, ambos com PID e duração registrados. O `no-new-privileges` impediu `sudo -n`; nenhum `clamdscan` chegou a examinar arquivos. O relatório registrou `warnings=1`, `errors=1` e `completed=0`. Não houve daemon, rede, privilégios ou montagens de host, portanto uma varredura real e os efeitos de `MaxThreads` continuam sem comprovação. `git diff --check` foi verificado após atualizar a documentação.

A escolha de separar a concorrência cliente decorre da diferença descrita pela documentação do ClamAV entre `MULTISCAN` escalonado pelo servidor e `IDSESSION`/solicitações paralelas controladas pelo cliente. Este protótipo usa workers `clamdscan` em vez de implementar o protocolo de socket diretamente; ver [guia de varredura](https://docs.clamav.net/manual/Usage/Scanning.html) e [protocolo ClamD](https://docs.clamav.net/manual/Usage/ClamdProtocol.html). O ciclo temporário do serviço Arch está registrado na fase seguinte.

## Fase 6: ciclo temporário do daemon ClamAV no Arch

O adaptador consulta `systemctl show --property=ActiveState --value clamav-daemon.service`. Se a unidade estiver ativa, reutiliza-a e não envia stop. Se estiver inativa ou falha, solicita `sudo -n systemctl start clamav-daemon.service`, roda os workers apenas depois de start bem-sucedido e tenta `sudo -n systemctl stop clamav-daemon.service` ao final, inclusive após falha dos workers ou interrupção tratável. O stop é tentado somente quando este fluxo iniciou a unidade. Não habilita serviços no boot e não grava em `clamd.conf` ou `freshclam.conf`. Se não for possível consultar o systemd, não altera unidades e tenta os workers contra um daemon existente; a falha de consulta continua visível no relatório.

Os resultados do estado, start, workers e stop são registrados como subprocessos da verificação ClamAV, com PID, duração, saída/erro e arquivos de artefato. Falha de start impede a varredura; falha de stop mantém erro no resumo. Os testes isolados verificam reuso sem stop, start/stop, cleanup após falha e interrupção, bloqueio de workers quando start falha, fallback sem systemd e telemetria. A suíte final passou no Docker descartável com rustfmt, Clippy (`-D warnings`) e 125 testes. O TDD inicial dos comandos de lifecycle falhou porque os helpers não existiam.

A execução `scripts/dev.sh run --tool clamav --threads 2 --path /tmp --non-interactive` enumerou 736 arquivos temporários, consultou dois workers e salvou seus resultados no relatório. O container não iniciou systemd (`System has not been booted with systemd`) e a proteção `no-new-privileges` bloqueou `sudo`; por isso nenhum daemon foi iniciado ou parado e nenhum arquivo foi escaneado. O código de saída foi 2, com um erro e um aviso. Não houve privilégios, rede ou montagens de host. Ainda é necessário testar numa VM Arch descartável a unidade real, socket activation, permissões, base de assinaturas, scan e encerramento do daemon.

Os comandos consultados seguem o [manual oficial de `systemctl`](https://www.freedesktop.org/software/systemd/man/latest/systemctl), o manual Arch do [`clamd`](https://man.archlinux.org/man/clamd.8.en) e a listagem oficial do [pacote Arch ClamAV](https://archlinux.org/packages/extra/x86_64/clamav/files/), que contém `clamav-daemon.service` e `clamav-daemon.socket`.

## Correção: serviço ClamAV compartilhado

A implementação anterior foi retirada: consultar uma unidade inativa e obter sucesso de `systemctl start` não comprova propriedade exclusiva. Outro cliente pode iniciá-la ou utilizá-la durante a auditoria; um `stop` poderia interromper esse cliente. Agora o SimpleSecurity apenas consulta o serviço. Se estiver inativo ou falho, registra erro e bloqueia os workers. Se a consulta falhar, tenta um daemon já existente e conserva a falha no relatório; essa conexão pode acionar socket activation configurada no sistema. A inicialização e limpeza seguras de um daemon privado continuam pendentes.

O teste de regressão foi escrito antes da correção e falhou porque o fluxo antigo iniciou o serviço simulado. Depois da mudança, `scripts/dev.sh check` passou com rustfmt, Clippy e 123 testes em Docker descartável. O Dockerfile passou a manter `Cargo.lock` existente durante o build; a imagem foi construída com `BASE_IMAGE=archlinux@sha256:77c25013573c376b92eb96021aa0e2920d7430c0cb81c44dcfe98838d4b05b4a scripts/dev.sh build`.

A demonstração `scripts/dev.sh run --tool clamav --threads 2 --path /tmp --non-interactive` enumerou 736 arquivos no contêiner, registrou que systemd estava indisponível e tentou dois workers. O `no-new-privileges` impediu sudo; nenhum arquivo foi escaneado. O relatório apresentou um erro e um aviso, com saída 2. O comportamento do systemd e de um daemon real ainda precisa de validação em VM Arch descartável; não foram acessados serviços do host.

## Daemon ClamAV privado para unidade inativa

Quando `clamav-daemon.service` está inativa ou falha, o coordenador verifica o socket da configuração nativa sem se conectar. Se existir, tenta o daemon configurado; se não existir, inicia um processo `clamd --foreground` próprio como usuário comum, em grupo de processos separado. O app cria diretório `0700`, configuração `0600`, socket `0600` e temporários privados; aguarda resposta PING por até 120 segundos e passa a configuração privada aos workers. Na conclusão, falha de privilégio ou interrupção tratável, envia SIGTERM ao filho criado, aguarda sua saída e remove o diretório. Saída, erro, PID, duração e diretivas de infraestrutura substituídas são preservados no relatório. Nenhuma unidade compartilhada recebe start ou stop explícito.

A configuração privada aceita somente `DatabaseDirectory`, `MaxScanSize` e `LogTime`; socket, TCP, identidade, PID, log e diretório temporário são substituídos ou desativados e registrados. Outras diretivas ativas são recusadas, inclusive `VirusEvent`; TCP nativo ou socket ambíguo também impedem fallback. O log integral do daemon é mantido em artefatos separados e exibido ao consultar o relatório; somente as saídas dos workers geram detecções, evitando duplicidade. Se systemd não puder ser consultado, ainda é tentado somente o daemon nativo e a falha da consulta é registrada.

Os testes escritos primeiro falharam pela ausência do supervisor, da inspeção de socket e da validação de caracteres de controle; o teste de duplicidade revelou duas detecções para um único arquivo. Depois das correções, `scripts/dev.sh check` passou em Docker descartável com rustfmt, Clippy e 138 testes. Testes de integração usaram o `clamd` e o `clamdscan` reais com uma assinatura artificial criada no próprio contêiner: comprovaram detecção da amostra, relatório, isolamento de permissões, reuso sem stop, recusa de preflight e limpeza após timeout, interrupção durante a inicialização ou durante um worker; perda de log é registrada como erro; a duração da etapa usa tempo decorrido para não somar processos sobrepostos. Nenhuma assinatura oficial, arquivo pessoal ou serviço do host foi acessado.

A execução `scripts/dev.sh run --tool clamav --threads 2 --path /tmp --non-interactive` no contêiner sem systemd e com `no-new-privileges` terminou com código 2: a consulta systemd e sudo falharam e nenhum arquivo foi realmente escaneado por essa execução da CLI. O teste real acima valida o coordenador em ambiente controlado, mas não comprova a unidade systemd, socket activation, senha sudo, assinaturas oficiais ou o fluxo completo em Arch instalado. Essas validações e o fallback quando systemd está indisponível permanecem pendentes. SIGKILL, falha de energia ou pane do sistema podem impedir a limpeza.

Referências: [configuração ClamAV](https://man.archlinux.org/man/clamd.conf.5.en), [manual do clamd](https://man.archlinux.org/man/clamd.8.en), [manual do clamdscan](https://man.archlinux.org/man/clamdscan.1.en) e [protocolo PING](https://docs.clamav.net/manual/Usage/ClamdProtocol.html).

## Fallback ClamAV sem systemd

Quando a consulta ao systemd falha, o coordenador agora inspeciona o socket nativo sem conectar e inicia o daemon privado se estiver ausente. A falha da consulta permanece registrada como erro, mesmo quando a varredura prossegue. O teste foi escrito primeiro e falhou por não iniciar o daemon; após a alteração, `scripts/dev.sh check` passou com rustfmt, Clippy e 139 testes em Docker descartável, incluindo clamd real e assinatura artificial. A execução `scripts/dev.sh run --tool clamav --threads 2 --path /tmp --non-interactive` iniciou o daemon privado e registrou código 2 porque a imagem não possui assinaturas em `/var/lib/clamav`; nenhum arquivo foi escaneado nessa demonstração. Systemd, sudo interativo e assinaturas oficiais ainda precisam de validação em Arch isolado.

## Saída incremental dos subprocessos

Os artefatos privados de stdout e stderr são criados e referenciados no manifesto antes de iniciar cada subprocesso. A saída é gravada enquanto o processo executa, inclusive para instalação, consulta do serviço, preflight de privilégios, workers ClamAV e daemon privado. Erros de escrita são registrados, e o outro pipe continua sendo lido para evitar bloqueio. Em interrupção abrupta, o relatório pode conservar saída parcial e estado pendente ou em execução; não é possível garantir a gravação em caso de falha do disco, falta de energia ou SIGKILL.

Os testes de disponibilidade antes do encerramento foram escritos antes da implementação e falharam inicialmente. `scripts/dev.sh fmt`, `scripts/dev.sh build` e `scripts/dev.sh check` passaram em Docker descartável: rustfmt, Clippy e 145 testes, incluindo saída dos workers, preflight e daemon durante a inicialização e falha de escrita. A execução `scripts/dev.sh run --tool clamav --threads 2 --path /tmp --non-interactive` enumerou 772 arquivos internos e terminou com código 2: o daemon não encontrou assinaturas na imagem, e o erro apareceu no relatório. Nenhum arquivo foi escaneado nessa demonstração; os testes usam dados artificiais isolados. O Docker não comprova systemd e assinaturas oficiais em Arch instalado.

A saída ainda é acumulada integralmente em memória para classificação e a consulta de relatórios pode carregá-la integralmente. Evitar crescimento proporcional à saída, sem perder detecções nem truncar os artefatos, permanece pendente antes da integração de ferramentas muito verbosas.

## Memória limitada para saída bruta

A CLI mantém stdout e stderr em artefatos privados e classifica a saída em blocos. Isso cobre as etapas sequenciais, os workers ClamAV, o preflight e o daemon privado. Os artefatos agregados do ClamAV são montados a partir dos arquivos individuais. A consulta `--report` e a exibição ao final da auditoria leem os artefatos em blocos, inclusive linhas sem quebra, mantendo a substituição de UTF-8 inválido e o escape de caracteres de controle. Uma detecção em linha excepcionalmente longa continua sendo contabilizada como ameaça, com o detalhe integral no artefato. O manifesto continua em memória e cresce com o número de achados.

O check em Docker Arch descartável, sem rede durante a execução, aprovou rustfmt, Clippy com warnings negados e 149 testes. A regressão de `--report` falhou por falta de memória no código anterior e passou com uma linha de 40 MiB sob um limite de espaço de endereçamento de 32 MiB. Os testes também verificaram a integridade de stdout e stderr capturados, achados no final da saída dos workers e classificação de status do UFW entre blocos.

## Adaptador Rkhunter

O adaptador executa a checagem local com elevação restrita ao subprocesso e sem prompt no modo não interativo. A checagem usa configuração nativa e desativa pausas, cores, escrita no log nativo e envio de e-mail. Os relatórios gravam a saída do subprocesso e sinalizam os marcadores de aviso. Um retorno não zero conserva a falha porque o Rkhunter sinaliza tanto avisos quanto erros dessa forma. As opções foram conferidas no [manual do Arch](https://man.archlinux.org/man/rkhunter.8).

A integração de CLI falhou primeiro porque o adaptador ainda não existia. Após a mudança, o check em Docker Arch aprovou rustfmt, Clippy e 154 testes, incluindo avisos no fim da saída, status neutro, dependência ausente e continuidade da auditoria. O binário e a política de elevação reais ficam para a homologação em VM.
