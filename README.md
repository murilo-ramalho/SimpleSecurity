# SimpleSecurity

O SimpleSecurity é um projeto de CLI em Rust para reunir verificações de segurança existentes no Linux em um único comando. O foco inicial é o Arch Linux. Ele foi concebido para executar as ferramentas sequencialmente, apresentar seus resultados e salvar um relatório local.

**Estado: implementação inicial.** O binário `security` oferece ajuda, validação de argumentos, perfis, configuração TOML e prévia do plano. O código também contém um executor sequencial de subprocessos com captura de saída, duração, timeout, cancelamento e solicitação de privilégio por subprocesso. Esse executor ainda não está ligado aos comandos de auditoria. Auditorias, relatórios e integrações ainda estão em desenvolvimento e não estão disponíveis para uso.

O SimpleSecurity não é um antivírus próprio. Seus resultados ajudam a investigar problemas, mas não comprovam que um sistema esteja seguro ou comprometido.

## Funcionalidades previstas

- Verificações com ClamAV, Rkhunter, Lynis, Pacman, UFW, OpenSnitch e utilitários do sistema.
- Execução sequencial, com paralelismo configurável para a varredura do ClamAV quando possível.
- Seleção de ferramentas e diretórios; perfil padrão restrito a arquivos do sistema.
- Configuração simples das ferramentas e de opções suportadas, respeitando as configurações existentes de cada aplicativo.
- Progresso baseado em informações reais, duração das etapas e relatório local, inclusive em falhas tratáveis.
- Identificação de dependências ausentes, oferta explícita de instalação quando suportada e solicitação de privilégios apenas quando necessários.
- Configuração padrão utilizável e acompanhamento local do estado, tempo e saída de cada processo.

A aplicação não terá telemetria, execução automática, interface gráfica, banco de dados ou servidor. Não excluirá arquivos nem alterará automaticamente configurações de segurança. A atualização de assinaturas será uma operação explícita, pois acessa a rede e altera a base local. O executor atual mantém stdout e stderr em memória; a integração com relatórios deverá tratá-los incrementalmente antes de executar verificações que possam produzir saída extensa.

## Requisitos e instalação

Estão previstos Linux, um binário compilado em Rust e as ferramentas externas selecionadas. O suporte inicial será direcionado ao Arch Linux. Cada ferramenta será uma dependência independente. Antes da execução, o aplicativo deverá identificar ferramentas ausentes e oferecer sua instalação quando houver um método suportado e validado, informando pacote, comando e privilégios necessários. A instalação somente ocorrerá com consentimento explícito; se for recusada ou falhar, as verificações independentes poderão continuar. Em modo não interativo, a aplicação não deverá instalar automaticamente.

**Ainda não há pacote ou instruções de instalação validadas.** Esta seção receberá versões suportadas e comandos de instalação após a implementação e testes em Arch. Não execute comandos de instalação presumidos a partir do plano.

## Uso planejado

| Comando | Finalidade |
| --- | --- |
| `security` | Executar o perfil padrão. |
| `security --full` | Perfil completo planejado, com escopo ampliado. A execução ainda não está implementada. |
| `security --network` | Perfil planejado de verificações de rede e serviços ativos. A execução ainda não está implementada. |
| `security --threads 10` | Solicitar paralelismo para o ClamAV, sujeito à capacidade efetiva disponível. |
| `security --tool clamav --tool lynis` | Selecionar ferramentas. |
| `security --path /caminho` | Selecionar diretórios para o ClamAV. |
| `security --report` | Consultar o relatório mais recente. |
| `security --help` | Consultar opções e exemplos. |

A configuração deverá documentar valores padrão, validação e precedência, sem sobrescrever arquivos de configuração dos aplicativos. As opções disponíveis dependerão do suporte verificado em cada ferramenta; parâmetros arbitrários ou perigosos não serão aceitos. A configuração TOML usa `$XDG_CONFIG_HOME/simplesecurity/config.toml`, com fallback para `~/.config/simplesecurity/config.toml`. Use `--config-init` para criar um exemplo, `--config-show` para consultar valores efetivos, `--config-check` para validar e `--config FILE` para selecionar outro arquivo. Argumentos CLI prevalecem sobre a configuração, que prevalece sobre os padrões. `--path` aceita diretórios existentes. `--threads` precisa ser maior que zero. Chaves desconhecidas são rejeitadas.

```bash
security --config-init
security --config-show
security --config-check
security --network --plan
security --tool clamav --threads 8 --path /tmp/teste --plan
```

As opções de auditoria ainda não executam verificações. `--plan` mostra somente a seleção efetiva. `--full` poderá incluir arquivos pessoais e outros sistemas de arquivos acessíveis; o escopo efetivo deverá ser mostrado antes da execução.

## Resultados e privacidade

O acompanhamento dos processos será local: estado, duração, saída, erros e código de retorno serão apresentados ou registrados conforme disponíveis. Nenhum dado de acompanhamento será enviado a terceiros.

O resumo deverá distinguir detecções, avisos, erros, etapas concluídas, ignoradas e interrompidas. Uma porta aberta, um serviço ativo ou uma alteração em arquivo de pacote não comprova uma invasão. Arquivos inacessíveis e outras limitações devem ser informados.

Relatórios podem conter caminhos, usuários, serviços, conexões e registros de autenticação. Eles deverão ser armazenados localmente em diretório privado; revise-os antes de compartilhar. A persistência incremental deverá preservar resultados parciais em interrupções tratáveis, mas não pode garantir gravação completa em falta de energia, `SIGKILL` ou falha de disco.

## Documentação

- [Verificações e interpretação](docs/VERIFICACOES.md)
- [Desenvolvimento e contribuição](CONTRIBUTING.md)
- [Orientações para agentes](AGENTS.md)
- [Política de segurança](SECURITY.md)
- [Plano de implementação](docs/PLANO.md)

A licença MIT é pretendida; o arquivo de licença ainda precisa ser adicionado antes da publicação.

Consulte as [decisões para a primeira versão](docs/DECISOES.md) para os perfis, configuração, dependências, concorrência, relatórios e distribuição definidos. Esse documento prevalece sobre pontos anteriormente apresentados como pendentes ou exemplos neste arquivo.

Para preparar o desenvolvimento, consulte o [ambiente Docker descartável](docker/README.md) e o [registro de progresso](docs/PROGRESSO.md).
