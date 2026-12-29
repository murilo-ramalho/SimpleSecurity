# Plano de implementação do SimpleSecurity

## Objetivo e limites

Criar uma aplicação CLI local em Rust para executar ferramentas de segurança existentes, inicialmente no Arch Linux, por meio do comando `security`. As verificações são sequenciais; somente o ClamAV poderá processar arquivos em paralelo. A interface de terminal deverá fornecer os recursos de progresso e atividade descritos abaixo; a escolha de bibliotecas Rust será feita durante a implementação, priorizando simplicidade e poucas dependências.

A aplicação não é um antivírus próprio, não garante a ausência de comprometimento e não substitui a interpretação dos resultados. Não terá telemetria, execução automática, servidor, banco de dados ou interface gráfica. Não excluirá, moverá ou colocará arquivos em quarentena, nem alterará automaticamente configurações de segurança. A atualização explícita das assinaturas do ClamAV é uma operação distinta que altera a base local e acessa a rede.

Este documento é um plano, não uma descrição de funcionalidades já disponíveis. Comandos e parâmetros devem ser validados na documentação e nas versões instaladas antes da implementação. A implementação deve documentar também efeitos inerentes às ferramentas, como arquivos temporários e logs próprios.

## Experiência e perfis

| Comando proposto | Comportamento |
| --- | --- |
| `security` | Perfil padrão: verificações do sistema e da rede, com varredura de arquivos restrita ao sistema operacional. |
| `security --full` | Todas as ferramentas disponíveis e escopo de arquivos ampliado, incluindo arquivos pessoais, com discos adicionais somente mediante caminhos explícitos. Mostrar escopo e exclusões antes da execução. |
| `security --network` | UFW, OpenSnitch, SS e serviços ativos via systemctl. |
| `security --threads 10` | Solicitar até 10 trabalhos simultâneos ao ClamAV; informar o limite efetivo ou sua indisponibilidade. |
| `security --report` | Exibir o relatório mais recente sem iniciar verificações. |
| `security --tool clamav --tool lynis` | Selecionar ferramentas por opção repetível. |
| `security --path /caminho` | Selecionar diretórios do ClamAV por opção repetível. |
| `security --help` | Mostrar opções, perfis e exemplos. |

Definir e testar a precedência e as combinações de `--full`, `--network`, `--tool` e `--path` antes de estabilizar a CLI. Rejeitar combinações ambíguas com mensagem clara. Validar threads como inteiro positivo e caminhos como entradas existentes e acessíveis; registrar falhas de acesso sem ocultar execução parcial. A seleção explícita de caminhos deve ser exibida ao usuário.

No perfil padrão, usar lista explícita de diretórios pertinentes ao sistema, por exemplo `/etc`, `/usr`, `/boot` e partes de `/var`. Definir as partes de `/var` e exclusões em configuração documentada. Excluir `/home`, outros arquivos pessoais, diretórios virtuais, caches desnecessários e discos adicionais; considerar pontos de montagem e links simbólicos para não atravessar para áreas excluídas. Informar caminhos omitidos, inacessíveis ou não existentes. No perfil completo, apresentar inclusões, exclusões e falhas de acesso; não prometer cobertura absoluta.

## Verificações planejadas

Cada adaptador verifica suas dependências e permissões, executa somente os comandos necessários e preserva saída, código de retorno e limitações. Antes da execução, detectar ferramentas ausentes e oferecer ao usuário sua instalação quando existir método suportado e validado. Apresentar pacote, comando, origem e privilégios necessários; obter consentimento explícito antes de instalar. Não instalar silenciosamente. Em modo não interativo, se recusada, indisponível ou falhar, registrar o resultado, marcar a verificação correspondente como ignorada e continuar as etapas independentes. A instalação é uma alteração explícita no sistema, distinta da auditoria; não habilitar serviços nem alterar configurações automaticamente. Usar argumentos separados, sem `shell=True`, e não interpolar entrada do usuário em comandos de shell.

| Ferramenta | Verificação proposta e interpretação |
| --- | --- |
| FreshClam | A primeira integração consulta `freshclam --version` e estima a idade dos arquivos locais `.cvd`/`.cld`, sem acessar rede ou modificar a base. A atualização ainda deve exigir opção explícita; idade local não comprova que a base é a mais recente. |
| ClamAV | Inventário local, concorrência cliente e daemon privado para unidade inativa implementados; a unidade compartilhada não é iniciada nem parada explicitamente. Validação real em VM Arch permanece pendente. |
| Rkhunter | Planejar `rkhunter --check --skip-keypress --nocolors`; preservar saída e tratar indícios como avisos para investigação. Um código diferente de zero pode indicar aviso ou erro. |
| Lynis | Planejar `lynis audit system --quick`; preservar avisos e sugestões, distinguindo-os de falhas de execução. |
| Pacman | Integrado por `pacman --color=never -Qkk` para verificar arquivos pertencentes aos pacotes. Divergências podem ter causas legítimas e não comprovam invasão. |
| UFW | Consultar estado e registrar ausência, inatividade ou erro. UFW inativo não prova ausência de outras regras de firewall. |
| OpenSnitch | Consultar estado do serviço instalado; detectar nomes de unidade de acordo com o pacote. Serviço ativo não comprova cobertura ou eficácia das regras. |
| SS | Registrar portas em escuta e conexões. Uma porta aberta não é automaticamente uma ameaça. |
| Systemctl | Listar serviços ativos e registrar erros de consulta. |
| Loginctl | Listar sessões disponíveis; não interpretar uma sessão desconhecida automaticamente como comprometimento. |
| Journalctl | Consultar registros de autenticação em uma janela documentada; registrar insuficiência de acesso e cobertura parcial. |

Os comandos UFW (`ufw status verbose`) e SS (`ss -H -a -n -t -u -p`) foram validados nos manuais do Arch. `pacman -Qkk` e suas opções de verificação foram conferidos no manual do Arch. O pacote oficial `opensnitch` confirma a unidade `opensnitchd.service`; `systemctl show`, `list-units`, `loginctl list-sessions` e as opções usadas de `journalctl` foram conferidos na documentação oficial do systemd/Arch. As opções `freshclam --version` e o diretório de assinaturas foram conferidos nos manuais oficiais do ClamAV. A consulta local não comprova atualidade em relação ao servidor. As integrações de Pacman, Loginctl e Journalctl ainda exigem validação em sistema Arch instalado; a consulta de logs pode revelar dados sensíveis e variar conforme distribuição e configuração.

## Configuração das ferramentas

Fornecer configuração padrão válida e documentada, utilizável sem configuração prévia, e oferecer configuração simples para selecionar ferramentas e personalizar opções suportadas por cada aplicativo, respeitando seus arquivos e configurações existentes. Definir na implementação o formato e a localização do arquivo, os padrões, validação, precedência entre CLI, configuração do SimpleSecurity e configuração própria de cada ferramenta, além de como informar conflitos e opções indisponíveis. Não sobrescrever configurações do sistema nem permitir argumentos arbitrários ou perigosos. Documentar as opções efetivamente suportadas, seus efeitos e exemplos verificados.

Cobrir cada opção com testes automatizados em diretórios temporários e com configurações fictícias, incluindo padrão, valores válidos e inválidos e efeitos relevantes. Nenhum teste automatizado deve alterar arquivos, serviços, assinaturas ou configurações reais do usuário. Testes de integração reais e privilegiados devem ser opcionais, explícitos e isolados.

## ClamAV: concorrência e ciclo de vida

O cliente enumera arquivos regulares nos caminhos selecionados, ignorando exclusões configuradas, links simbólicos e montagens internas. Registra erros de cobertura e cria listas temporárias com permissão `0600`, removidas após a etapa. Divide caminhos round-robin em lotes equilibrados e chama um `clamdscan --fdpass --infected --file-list` por lote; o executor limita processos simultâneos a `clamav.threads`, validado entre 1 e 64. O limite vale para clientes SimpleSecurity nesta execução, não coordena clientes externos nem aumenta `MaxThreads` no daemon. O daemon pode reduzir o paralelismo efetivo. O scanner reutiliza configurações nativas e não altera nem remove arquivos. Em Arch com systemd, consulta `clamav-daemon.service`; se inativo ou falho, verifica o socket nativo sem conectar. Um socket existente é usado pelos workers; se ausente, inicia um `clamd` privado com socket e configuração próprios e o encerra após a etapa. Se a consulta falhar, aplica a mesma inspeção de socket e registra a falha como erro; a conexão a um socket existente pode acionar socket activation.

`--threads N` limita quantos processos clientes do SimpleSecurity podem ficar ativos. Em terminal interativo, `sudo -v` confirma autorização uma vez antes dos workers, que usam `sudo -n`; sem TTY não há prompt. O relatório retém estado, PID, duração, código, erro e artefatos separados por processo. O paralelismo efetivo também depende da capacidade configurada no daemon e de outros clientes; SimpleSecurity não altera `clamd.conf`. Testes de permissões, falhas do serviço, ativação por socket e limpeza numa VM Arch descartável continuam pendentes.

## Privilégios e execução

A aplicação principal deve executar como usuário comum. Cada verificação declara suas necessidades e solicita elevação somente para o subprocesso que dela precisa, com uma explicação clara. Em caso de recusa, falta de ferramenta de elevação ou ambiente não interativo, registrar a limitação e continuar as verificações independentes. Nunca armazenar senhas. Validar argumentos, caminhos e ambiente de execução; tratar sequências de controle e formatação provenientes de saída externa de modo seguro.

Acompanhar localmente cada processo com estado (pendente, em execução e estado final), horário de início, duração, saída, erros e código de retorno quando disponíveis. Mostrar atividade mesmo sem progresso mensurável e registrar esses dados nos relatórios; não transmitir telemetria. Executar etapas uma de cada vez, com captura incremental de stdout e stderr, evitando bloqueios por buffers cheios. Definir tratamento de encerramento de subprocessos, falhas ao iniciar, sinais e processos filhos. Dependências entre etapas, como disponibilidade de assinaturas para o ClamAV, precisam ser explícitas; falha em uma etapa não deve apagar resultados de outras.

## Progresso e resumo

A barra geral representa etapas encerradas sobre o total selecionado, inclusive etapas com falha ou ignoradas; não representa volume de trabalho nem previsão de duração. Mostrar tempo decorrido geral e duração individual. Exibir progresso individual somente quando houver medida real e denominador confiável; caso contrário, usar indicador de atividade e tempo decorrido. Não derivar porcentagens de mensagens heurísticas.

O resumo deve distinguir etapas concluídas, ameaças detectadas, avisos, erros, etapas ignoradas e interrompidas. Uma detecção do ClamAV é identificada como tal; avisos do Lynis e Rkhunter, mudanças em pacotes, serviços e portas exigem contexto e análise humana. Não chamar uma etapa incompleta de aprovada. Definir códigos de saída da aplicação para execução bem-sucedida, achados, falhas e interrupções, documentando precedência quando houver múltiplos estados.

## Relatórios e privacidade

Salvar relatórios completos quando as verificações falharem normalmente e preservar resultados parciais em interrupções, sempre identificando claramente etapas iniciadas, concluídas, ignoradas ou interrompidas. Proposta: `~/.local/state/simplesecurity/reports/`, respeitando `XDG_STATE_HOME` quando definido, com diretório e arquivos privados. Os relatórios podem conter caminhos, nomes de usuários, serviços, conexões e registros de autenticação; orientar o usuário a revisá-los antes de compartilhar.

Registrar perfil e escopo efetivo, data e duração, ferramentas e versões quando disponíveis, comandos sem segredos, códigos de saída, stdout e stderr, avisos, erros, exclusões e limites de acesso. Gravar saída incrementalmente e atualizar metadados de maneira segura; `--report` lê o relatório mais recente sem executar auditorias. Tratar relatórios ausentes, incompletos ou ilegíveis com mensagens claras.

Não é possível garantir gravação completa diante de `SIGKILL`, falta de espaço, falha de energia ou falha do sistema de arquivos. A gravação incremental deve preservar o máximo possível e nunca apresentar um arquivo parcial como completo. Definir retenção e remoção de relatórios como ações controladas pelo usuário, sem exclusão automática.

## Arquitetura e distribuição

```text
SimpleSecurity/
├── README.md
├── LICENSE
├── .gitignore
├── Cargo.toml
├── AGENTS.md
├── CONTRIBUTING.md
├── SECURITY.md
├── docs/
├── src/
│   ├── main.rs
│   ├── cli.rs
│   ├── config.rs
│   ├── runner.rs
│   ├── report.rs
│   ├── models.rs
│   └── checks/
│       ├── mod.rs
│       ├── clamav.rs
│       ├── host.rs
│       └── network.rs
└── tests/
```

Estrutura proposta: CLI para argumentos e interface de terminal; configuração para perfis e caminhos; executor para subprocessos e sinais; modelos simples para resultados; relatórios para persistência; adaptadores para ferramentas. Evitar frameworks, abstrações e dependências desnecessárias. Bibliotecas de interface e demais crates serão escolhidas conforme necessidades verificadas; ferramentas externas são dependências independentes, verificadas conforme a seleção.

Preparar `Cargo.toml` com metadados e binário `security`, `LICENSE` MIT, `.gitignore`, instruções de instalação e desenvolvimento no README e testes básicos. Versionar `Cargo.lock` para o binário. Confirmar disponibilidade e nomes de pacotes no Arch antes de publicar comandos de instalação. Não incluir um serviço ou agendamento.

## Ciclo de desenvolvimento e evidências

Trabalhar na branch atual em incrementos pequenos e verificáveis. Para cada comportamento, escrever um teste, observar a falha esperada no Docker descartável, implementar a menor solução e refatorar com a suíte passando. Executar também a aplicação no mesmo ambiente com um cenário controlado para comprovar o resultado observável. Atualizar a documentação e revisar o diff antes de criar um commit local com Conventional Commits. Não criar branches, workflows ou enviar commits para origin ou outro remoto.

Registrar em `docs/PROGRESSO.md`, quando a implementação começar, o comportamento entregue, cenário e resultado esperado, comandos executados, resultado observado, testes aprovados e limitações. Referenciar o commit anterior ou identificar a entrega pelo assunto do commit, evitando exigir seu próprio hash no arquivo. Guardar logs extensos como artefatos locais, sem dados pessoais nem arquivos gerados desnecessários no Git. Uma etapa só estará concluída com evidência de comportamento e verificações aprovadas. Falhas impedem concluir a entrega, mas devem ser registradas com clareza.

Após mudanças de código, executar no container as verificações pertinentes e, antes do commit da entrega, formatação, Clippy, testes e execução de demonstração. Os comandos previstos são `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` e `cargo test --locked`. Validá-los quando o pacote existir. Casos intencionalmente com aviso, erro ou interrupção devem comprovar o código de saída esperado, sem exigir sucesso desses cenários.

## Ambiente Docker descartável

Preparar como primeira entrega um Dockerfile de desenvolvimento baseado em Arch Linux, `.dockerignore` e um script local que construa a imagem e execute verificações e demonstrações. Fixar a imagem por digest e registrar toolchain e versões das ferramentas para reprodução. Separar preparação com downloads da execução de testes, que deve funcionar sem rede quando as dependências estiverem preparadas. Scripts locais não são workflows do GitHub.

Executar testes e aplicação exclusivamente em containers descartáveis durante o desenvolvimento. Copiar o código para o ambiente de build, excluindo `.git`, segredos e dados pessoais. Usar usuário comum para a aplicação, HOME e diretórios XDG internos, arquivos fictícios, filesystem temporário e limites de CPU, memória e processos. Usar remoção automática do container ao terminar e limpeza dos recursos próprios também em falha ou interrupção. Imagens e caches podem permanecer e sua limpeza deve ser direcionada, sem comandos globais de prune.

Não montar raiz, HOME, dispositivos, sockets de serviços ou socket Docker do host no container. Não compartilhar rede ou namespace de processos do host, não usar `--privileged` nem conceder capacidades amplas. Manter as proteções padrão do runtime, reduzir capacidades e impedir ganho de privilégios nos testes comuns. Código do projeto, quando montado em vez de copiado, deve ser somente leitura, com compilação e saída em diretórios internos. Exportar apenas evidências selecionadas para um diretório local de artefatos, sem expor outras áreas do computador ao container.

Pacotes de teste podem ser preparados na imagem. Instalação interativa e elevação serão simuladas na suíte automática. Integrações reais adicionais só podem modificar o ambiente descartável, nunca pacotes, assinaturas, serviços ou configurações do host. Se Docker estiver indisponível, registrar o bloqueio e continuar tarefas documentais, sem executar a aplicação ou testes diretamente no computador como alternativa.

Docker compartilha o kernel e não reproduz integralmente uma instalação Arch com systemd, sessões, logs e firewalls reais. Validar respostas com simuladores e testar as ferramentas que funcionem nesse ambiente. Registrar como não comprovados os comportamentos que dependam de um sistema completo. Para comprová-los futuramente, usar uma VM Arch descartável, sem enfraquecer o isolamento do container. Um resultado em container não equivale a uma auditoria do computador do usuário.

Referências do ambiente estão na [documentação de execução Docker](https://docs.docker.com/engine/containers/run/) e na [documentação de segurança Docker](https://docs.docker.com/engine/security/).

## Fases e critérios de aceite

| Fase | Entrega e comprovação no ambiente descartável | Commit local sugerido |
| --- | --- | --- |
| 0 | Ambiente Docker, runner local, pacote mínimo e teste inicial. Demonstrar execução sem acesso aos diretórios ou serviços do host. | `build: add disposable development environment` |
| 1 concluída | CLI inicial, configuração TOML, perfis e validação. Os 20 testes e a prévia de rede passaram em Docker. | `feat: add cli and validated configuration` |
| 2 concluída | Executor sequencial validado em Docker, com captura simultânea, falhas, timeout, cancelamento, argumentos seguros e wrapper de privilégio simulado; 32 testes passaram e `security --help` executou no container. | `feat: add sequential process runner` |
| 3 concluída | Relatórios incrementais, saída binária privada, resumo conservador, códigos 0/1/2/3/4/130/143, consulta de `--report` e execução sequencial simulada com falha/interrupção. Os 50 testes passaram em Docker. | `feat: add incremental audit reports` |
| 4 em andamento | Catálogo de dependências, `security --doctor`, adaptadores Pacman, UFW, OpenSnitch, SS, Systemctl, Loginctl e Journalctl e coordenador sequencial concluídos. Pacman verifica arquivos de pacotes com `-Qkk`; OpenSnitch consulta somente `opensnitchd.service`; Systemctl lista serviços ativos; Loginctl lista sessões; Journalctl filtra facilities `auth` e `authpriv` em janela configurável e solicita elevação no subprocesso. Pendentes: validação em VM Arch das verificações de integridade, serviço, firewall e journal. O container não valida o estado do host. | `feat: audit pacman integrity` |
| 5 em andamento | Status local e atualização explícita do FreshClam implementados. O ClamAV tem inventário com exclusões e limites de symlink/montagem, lotes privados, concorrência de clientes limitada a 1–64 e daemon privado quando o serviço Arch está inativo e o socket nativo ausente. Pendem comprovação de socket activation e assinaturas em VM Arch. | `feat: limit clamav client concurrency` |
| 6 | Interface, perfis integrados, instalação e documentação final. Demonstrar uma execução completa em cenário controlado, revisão de logs e suíte aprovada. Preparar empacotamento sem publicar. | `docs: document verified usage and installation` |

Cada fase pode gerar vários commits focados, com documentação acompanhando o código. Antes de cada commit, revisar `git status` e o diff, incluir apenas arquivos da entrega e preservar alterações preexistentes do usuário. Commits são feitos no repositório local pelo agente, fora do container de testes, que não recebe `.git`.

O relatório recebe stdout e stderr progressivamente em artefatos privados, inclusive dos subprocessos paralelos e do daemon privado. A CLI classifica e exibe os artefatos em blocos, preservando os bytes completos no disco. O manifesto em memória cresce com a quantidade de achados, e a classificação registra uma mensagem resumida para uma linha de detecção excepcionalmente longa, com o detalhe no artefato.

## Referências oficiais

- [ClamAV: varredura e interações entre opções do clamdscan](https://docs.clamav.net/manual/Usage/Scanning.html).
- [ClamAV: protocolo clamd e limites de concorrência](https://docs.clamav.net/manual/Usage/ClamdProtocol.html).
- [Manual do Rkhunter no Arch](https://man.archlinux.org/man/rkhunter.8).
- [Manual do Pacman no Arch](https://man.archlinux.org/man/pacman.8).
- [Documentação do OpenSnitch](https://github.com/evilsocket/opensnitch/wiki).
- [Documentação do Lynis](https://cisofy.com/documentation/lynis/).

Consultar também os manuais oficiais instalados das demais ferramentas antes de implementar seus comandos e verificar diferenças entre versões.

Consulte as [decisões para a primeira versão](DECISOES.md) para os perfis, configuração, dependências, concorrência, relatórios e distribuição definidos. Esse documento prevalece sobre pontos anteriormente apresentados como pendentes ou exemplos neste arquivo.
