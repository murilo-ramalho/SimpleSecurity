# Desenvolvimento descartável

O ambiente usa Arch Linux e Rust dos repositórios oficiais. Nenhuma ferramenta de auditoria é instalada nesta etapa. O aplicativo ainda não possui Cargo.toml ou testes.

Execute os comandos a partir da raiz do repositório, com acesso a um daemon Docker já configurado.

```sh
scripts/dev.sh build
scripts/dev.sh smoke
```

`build` baixa a base, resolve seu digest e imprime a referência imutável usada no Dockerfile. O build pode baixar pacotes e, quando existir um projeto Cargo com lockfile, suas dependências. Para repetir uma base, forneça sua referência por `BASE_IMAGE`. Os pacotes Arch continuam sujeitos ao estado dos mirrors. Essa preparação ainda não garante reprodução idêntica de pacotes entre builds.

`smoke` verifica usuário comum, ausência do socket Docker e do diretório Git, escrita no estado temporário e compilação e execução de um pequeno programa Rust. Não equivale a testes do aplicativo nem a prova completa de isolamento.

Quando a aplicação existir, estes comandos estarão disponíveis.

```sh
scripts/dev.sh check
scripts/dev.sh run --help
```

`check` executa rustfmt, Clippy e testes. `run` executa o binário security com os argumentos fornecidos. Ambos exigem Cargo.toml e Cargo.lock, disponíveis desde a implementação inicial. As dependências precisam estar preparadas na imagem, que deve ser reconstruída após mudanças no código. Nenhum comando executa o aplicativo diretamente no host.

O build, o smoke test e os primeiros testes da aplicação foram validados com Rust e Cargo 1.100.1. O `/tmp` permite executar os binários compilados e continua temporário, com `nosuid` e `nodev`.

Os containers rodam sem rede, como usuário comum, com filesystem somente leitura e /tmp temporário. O runner limita CPU, memória e processos, remove capacidades e impede ganho de privilégios. Não há volumes, portas publicadas, namespaces do host ou socket Docker dentro do container. A remoção automática e o tratamento de interrupções limpam o container próprio. Imagem e cache de build permanecem disponíveis, sem limpeza global.

O estado e os relatórios gerados desaparecem com o container. Nesta etapa a evidência é a saída do terminal. Não há exportação automática de arquivos. O limite inicial de 2 GiB pode precisar de ajuste quando integrações reais de ClamAV forem adicionadas, com justificativa registrada.

Docker compartilha o kernel do host. Systemd, firewall e sessões de um Arch completo exigem validação adicional em VM descartável, conforme o plano.

Consulte a [documentação oficial de execução Docker](https://docs.docker.com/engine/containers/run/) para os controles usados pelo runner.

Se o usuário já foi adicionado ao grupo Docker, uma sessão aberta anteriormente pode continuar sem esse grupo. Nesta sessão, `newgrp docker` permitiu acessar o daemon sem alterar permissões do socket. Execute o runner nessa subsessão ou em uma nova sessão com os grupos atualizados.
