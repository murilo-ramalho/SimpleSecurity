# SimpleSecurity

O SimpleSecurity é um projeto de CLI em Rust para reunir verificações de segurança existentes no Linux em um único comando. O foco inicial é o Arch Linux. Ele foi concebido para executar as ferramentas sequencialmente, apresentar seus resultados e salvar um relatório local.

**Estado: implementação inicial.** O binário `security` oferece ajuda, configuração TOML, prévia do plano, consulta ao último relatório com `--report`, diagnóstico de dependências com `--doctor`, auditorias de FreshClam, ClamAV, Rkhunter, Pacman, UFW, OpenSnitch, SS, Systemctl, Loginctl e Journalctl e atualização explícita das assinaturas FreshClam. As ferramentas integradas podem ser selecionadas em sequência e registradas em um relatório. Para ClamAV, o app consulta `clamav-daemon.service` e pode iniciar uma instância privada temporária quando a unidade está inativa ou sua consulta falha e não há socket configurado existente.

O SimpleSecurity não é um antivírus próprio. Seus resultados ajudam a investigar problemas, mas não comprovam que um sistema esteja seguro ou comprometido.

## Funcionalidades previstas

- A integração de Lynis ainda está pendente.
- ClamAV divide o inventário em lotes e limita o número de processos cliente simultâneos por `clamav.threads`/`--threads` (1–64). `MaxThreads` do daemon pode reduzir o paralelismo efetivo, mas nunca é alterado.
- Seleção de ferramentas e diretórios; perfil padrão restrito a arquivos do sistema.
- Configuração simples das ferramentas e de opções suportadas, respeitando as configurações existentes de cada aplicativo.
- Progresso baseado em informações reais, duração das etapas e relatório local, inclusive em falhas tratáveis.
- Identificação de dependências ausentes, oferta explícita de instalação quando suportada e solicitação de privilégios apenas quando necessários.
- Configuração padrão utilizável e acompanhamento local do estado, tempo e saída de cada processo.

A aplicação não terá telemetria, execução automática, interface gráfica, banco de dados ou servidor. Não excluirá arquivos nem alterará automaticamente configurações de segurança. A atualização de assinaturas será uma operação explícita, pois acessa a rede e altera a base local. O relatório registra mudanças de etapa em JSON e grava stdout/stderr progressivamente em artefatos binários privados. A CLI classifica a saída lendo os artefatos em blocos e exibe os relatórios sem acumular o conteúdo bruto em memória.

## Requisitos e instalação

O suporte inicial é direcionado ao Arch Linux. UFW e SS identificam suas dependências e oferecem instalação consentida quando houver terminal interativo; os outros adaptadores ainda não estão implementados. A aplicação principal usa conta comum e solicita elevação apenas ao processo de instalação ou verificação que dela precisa. Em modo não interativo, não instala automaticamente.

**Ainda não há pacote ou instruções de instalação validadas.** Esta seção receberá versões suportadas e comandos de instalação após a implementação e testes em Arch. Não execute comandos de instalação presumidos a partir do plano.

## Uso planejado

| Comando | Finalidade |
| --- | --- |
| `security` | Executar o perfil padrão. |
| `security --full` | Perfil completo planejado, com escopo ampliado. A execução ainda não está implementada. |
| `security --network` | Executar UFW, OpenSnitch, SS e Systemctl em sequência; falhas e ausências ficam no relatório. |
| `security --threads 10` | Solicitar paralelismo para o ClamAV, sujeito à capacidade efetiva disponível. |
| `security --tool clamav --tool lynis --plan` | Pré-visualizar seleção; as auditorias dessas ferramentas ainda não estão disponíveis. |
| `security --tool ufw` | Consultar o estado e as regras gerenciadas pelo UFW; gera relatório. |
| `security --tool ss` | Registrar sockets TCP/UDP, portas em escuta e conexões visíveis ao usuário; gera relatório. |
| `security --tool ss --tool ufw` | Executar SS e depois UFW, em um relatório; a ordem dos argumentos define a ordem das etapas. |
| `security --tool rkhunter` | Executar as verificações locais do Rkhunter e registrar os avisos. |
| `security --tool pacman` | Verificar os arquivos dos pacotes instalados com `pacman -Qkk`. |
| `security --tool freshclam` | Consultar a versão e a idade local das assinaturas, sem atualizar ou acessar a rede. |
| `security --tool clamav` | Examinar os arquivos selecionados pelo daemon ClamAV já ativo; sem remoção ou quarentena. |
| `security --update-only` | Atualizar assinaturas explicitamente usando a configuração nativa do FreshClam; pode acessar a rede e gravar a base local. |
| `security --tool opensnitch` | Consultar o estado da unidade `opensnitchd.service`; não valida as regras de saída. |
| `security --tool systemctl` | Registrar os serviços de sistema ativos segundo systemd. |
| `security --tool loginctl` | Registrar as sessões visíveis ao systemd-logind. |
| `security --tool journalctl` | Registrar eventos `auth` e `authpriv` do journal, na janela configurada. |
| `security --doctor` | Verificar executáveis das ferramentas habilitadas e mostrar pacotes Arch conhecidos. É somente leitura. |
| `security --doctor --network` | Verificar apenas dependências do perfil de rede. |
| `security --path /caminho` | Selecionar diretórios para o ClamAV. |
| `security --report` | Consultar o relatório mais recente. |
| `security --help` | Consultar opções e exemplos. |

A configuração TOML usa `$XDG_CONFIG_HOME/simplesecurity/config.toml`, com fallback para `~/.config/simplesecurity/config.toml`. Use `--config-init` para criar um exemplo, `--config-show` para consultar valores efetivos, `--config-check` para validar e `--config FILE` para selecionar outro arquivo. Argumentos CLI prevalecem sobre a configuração, que prevalece sobre os padrões. `[clamav].signature_directory` define o diretório lido pela consulta local de assinaturas (padrão `/var/lib/clamav`) e deve ser absoluto; não altera a configuração nativa do ClamAV. `--path` aceita diretórios existentes. `--threads` aceita de 1 a 64 processos cliente simultâneos; valores fora desse limite são rejeitados para evitar abrir uma quantidade descontrolada de processos e listas temporárias. Chaves desconhecidas são rejeitadas.

```bash
security --config-init
security --config-show
security --config-check
security --doctor --network
security --network --plan
security --tool clamav --threads 8 --path /tmp/teste --plan
security --tool clamav --threads 4 --path /tmp/teste
```

`security --tool ufw` executa `/usr/bin/ufw status verbose` no subprocesso com privilégios e salva o resultado em relatório local. O caminho absoluto evita executar um binário que apenas tenha sido colocado antes no `PATH`. Se o UFW estiver ausente, oferece instalar o pacote `ufw` quando houver terminal interativo; a resposta padrão é não. A instalação usa `/usr/bin/pacman -S --needed` e preserva a confirmação do próprio Pacman. A saída da instalação é transmitida ao terminal e salva no relatório junto com estado, duração, PID e código de saída. `--non-interactive` não instala e registra as etapas de instalação e verificação como ignoradas. O estado inativo é um aviso, não uma ameaça; o relatório do UFW cobre somente regras gerenciadas pelo próprio UFW.

`security --tool ss` executa `/usr/bin/ss -H -a -n -t -u -p` como usuário comum. Ele registra sockets TCP e UDP em escuta ou em outros estados, com portas numéricas e processos quando o kernel permite mostrá-los ao usuário. Uma porta ou conexão não é classificada automaticamente como ameaça. Se `ss` estiver ausente, a instalação de `iproute2` só é proposta em terminal interativo e após confirmação explícita. As ferramentas implementadas podem ser combinadas repetindo `--tool`; o CLI executa as etapas sequencialmente, na ordem selecionada, e salva um relatório único. Uma dependência ausente ou instalação recusada é registrada como ignorada, e verificações posteriores ainda podem rodar. Seleções que incluam ferramentas ainda não implementadas são recusadas antes da auditoria.

OpenSnitch é consultado com `systemctl show` para a unidade `opensnitchd.service`. Estado inativo ou unidade ausente gera aviso; serviço ativo não comprova que as regras de saída estejam corretas nem que o firewall esteja efetivamente filtrando conexões. A lista de serviços usa `systemctl --no-pager --no-legend --plain --type=service --state=active list-units`, sem elevação, e não classifica serviços ativos como ameaça. Se systemd não estiver em execução ou acessível, a falha é registrada no relatório.

Loginctl usa `loginctl --no-pager --no-legend list-sessions`; uma sessão listada é evidência para revisão, não um achado automático. Journalctl consulta somente o journal do sistema com `--facility=auth,authpriv` e `--since="N hours ago"`. A janela padrão é 24 horas e pode ser alterada em `[journalctl].since_hours`; no perfil `--full`, a janela tem pelo menos sete dias. O subprocesso Journalctl solicita privilégios para tentar ler o journal completo; se a elevação não estiver disponível, o erro fica no relatório. A consulta pode conter dados pessoais e não inclui eventos que não tenham essas facilities, dados retidos fora da janela ou registros inacessíveis.

O adaptador Rkhunter executa a checagem local com privilégios somente no subprocesso. A saída fica no relatório do SimpleSecurity, com os avisos sinalizados para revisão. O comando desativa o log nativo e o envio de e-mail. O código não zero mantém a etapa incompleta porque a ferramenta usa esse retorno para aviso ou erro.

Pacman executa `pacman --color=never -Qkk` sem elevação ou alteração do sistema. Diferenças e arquivos inacessíveis indicados por avisos viram avisos no resumo e permanecem detalhados na saída do relatório; não são tratados como ameaça. A verificação depende dos metadados disponíveis nos pacotes e do acesso do usuário aos arquivos.

FreshClam executa somente `freshclam --version` e consulta os horários de modificação de arquivos `.cvd`/`.cld` no diretório configurado em `[clamav].signature_directory` (padrão `/var/lib/clamav`). A base ausente ou com algum arquivo há mais de 48 horas gera aviso. Isso é uma estimativa local: não valida as assinaturas nem consulta se há versão mais nova no servidor. O comando não atualiza nem se conecta à rede.

`security --update-only` é uma ação separada e explícita. Executa `/usr/bin/freshclam` uma vez, sem `--daemon`, para usar a configuração nativa `freshclam.conf`; a aplicação não edita esse arquivo. A ação pode baixar e gravar bases e usa rede. Apenas esse subprocesso pede privilégios; `--non-interactive` usa `sudo -n` e falha sem abrir prompt. O resultado, duração e saídas são registrados mesmo se a elevação ou atualização falhar. Esse modo não executa uma varredura ClamAV. Para ferramentas selecionadas, somente `--tool freshclam` é aceito.

`security --tool clamav` enumera arquivos regulares nos diretórios padrão (`/etc`, `/usr`, `/boot`, `/opt` e `/var/lib/pacman/local`), aplica exclusões configuradas e ignora links simbólicos, pontos de montagem internos e outros tipos de arquivo. `--full` também inclui `/home`, `/root`, `/tmp` e `/var/tmp`; `--path` substitui os diretórios para a execução. A enumeração usa listas temporárias privadas que são removidas após a etapa. O inventário é dividido em lotes equilibrados e cada processo `/usr/bin/clamdscan --fdpass --infected --file-list` recebe seu lote próprio; no máximo `--threads N` processos cliente rodam ao mesmo tempo. Em terminal interativo, o programa valida a autorização uma vez com `sudo -v`; os scanners usam `sudo -n` para não disputar prompts.

O ClamAV precisa de assinaturas utilizáveis. Em Arch com systemd, se `clamav-daemon.service` estiver ativa, os scanners usam a configuração nativa. Se estiver inativa ou falha, o app inspeciona o socket nativo sem conectar: se existir, tenta usá-lo; se estiver ausente, inicia `clamd --foreground` como usuário comum com socket e diretório temporários privados e aguarda até 120 segundos por `PING`. Após os workers, encerra e aguarda somente o processo privado, inclusive após interrupção tratável. A unidade compartilhada não é iniciada nem parada explicitamente. Conectar ao socket existente pode acionar socket activation do systemd; essa instância não é encerrada pelo app.

A instância privada preserva as diretivas nativas `DatabaseDirectory`, `MaxScanSize` e `LogTime`; socket, porta TCP, usuário, PID, log e diretório temporário usam valores privados ou são desativados, e as diretivas substituídas são registradas no relatório. Outras diretivas ativas são rejeitadas com erro: essa lista restrita evita ignorar configurações de segurança ou executar ações externas. Diretório e configuração privados usam permissões `0700` e `0600`. Se a consulta do systemd falhar, o app verifica o socket nativo e, se ausente, tenta o daemon privado; a falha do systemd permanece como erro no relatório, mesmo quando a varredura consegue prosseguir. TCP configurado, caminhos de socket ambíguos e erros de acesso impedem o fallback privado. O daemon pode reduzir a cobertura e o paralelismo. Detecções exigem revisão, e os arquivos examinados não são alterados.

`--doctor` apenas procura executáveis no `PATH` e apresenta o pacote Arch associado; não verifica permissões necessárias para auditorias, estado de serviços nem instala pacotes. `--plan` mostra somente a seleção efetiva. `--network` executa UFW, OpenSnitch, SS e Systemctl na ordem do perfil; uma ferramenta ausente pode ser ignorada e a cobertura fica parcial. `--full` ainda contém ferramentas pendentes e não pode ser executado. `--report` é uma ação isolada e não pode ser combinada com opções de auditoria ou configuração.

## Resultados e privacidade

O acompanhamento dos processos será local: estado, duração, saída, erros e código de retorno serão apresentados ou registrados conforme disponíveis. Nenhum dado de acompanhamento será enviado a terceiros.

O modelo de relatório distingue detecções, avisos, erros, etapas concluídas, ignoradas e interrompidas. Uma porta aberta, um serviço ativo ou uma alteração em arquivo de pacote não comprova uma invasão. Arquivos inacessíveis e outras limitações devem ser informados.

Relatórios ficam em `$XDG_STATE_HOME/simplesecurity/reports/` ou, sem `XDG_STATE_HOME`, em `~/.local/state/simplesecurity/reports/`. Os diretórios são privados (`0700` no Linux); manifestos JSON e artefatos de saída usam permissão `0600`. O manifesto é substituído atomicamente após cada atualização; os arquivos laterais recebem stdout/stderr durante a execução. Relatórios podem conter caminhos, usuários, serviços, conexões e registros de autenticação; revise-os antes de compartilhar. `--report` mostra o último relatório e escapa caracteres de controle da saída externa. Uma interrupção abrupta pode deixar o estado em execução e a saída parcial; falta de energia, `SIGKILL` ou falha de disco podem impedir a gravação dos dados restantes.

## Documentação

- [Verificações e interpretação](docs/VERIFICACOES.md)
- [Desenvolvimento e contribuição](CONTRIBUTING.md)
- [Orientações para agentes](AGENTS.md)
- [Política de segurança](SECURITY.md)
- [Plano de implementação](docs/PLANO.md)

A licença MIT é pretendida; o arquivo de licença ainda precisa ser adicionado antes da publicação.

Consulte as [decisões para a primeira versão](docs/DECISOES.md) para os perfis, configuração, dependências, concorrência, relatórios e distribuição definidos. Esse documento prevalece sobre pontos anteriormente apresentados como pendentes ou exemplos neste arquivo.

Para preparar o desenvolvimento, consulte o [ambiente Docker descartável](docker/README.md) e o [registro de progresso](docs/PROGRESSO.md).
