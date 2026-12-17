# Progresso do desenvolvimento

## Ambiente de desenvolvimento

Entrega inicial de `.gitignore`, `.dockerignore`, Dockerfile Arch com Rust, runner local e documentação. O código-fonte é copiado para a imagem sem `.git` e dados locais. O runner configura execução descartável sem montagens do host.

Verificações realizadas nesta entrega incluem `bash -n scripts/dev.sh docker/entrypoint.sh`, `git diff --check` e consulta das regras de ignore. A sintaxe dos scripts foi aprovada.

A tentativa de `scripts/dev.sh smoke` encerrou com erro claro de daemon Docker indisponível ou acesso negado. `docker pull archlinux:base-devel` também encontrou acesso negado ao socket e `sudo -n docker pull archlinux:base-devel` exigiu senha. Não foi possível construir ou executar a imagem neste ambiente. Nenhum teste Rust ou aplicação foi executado no host. A validação em container permanece pendente até haver acesso ao daemon.

O assunto do commit desta entrega é `build: add disposable docker development environment`. A fase zero continua parcial, pois ainda faltam validação real da imagem e pacote Rust mínimo.

## Validação do acesso e da toolchain

O grupo Docker foi concedido ao usuário. A sessão antiga permaneceu sem esse grupo, mas `newgrp docker` permitiu acessar o daemon 29.10.2. O build e `scripts/dev.sh smoke` passaram nessa subsessão, sem executar binários Rust no host.

Foi usada a base `archlinux@sha256:77c25013573c376b92eb96021aa0e2920d7430c0cb81c44dcfe98838d4b05b4a`. Rust e Cargo informaram versão 1.100.1. O teste comprovou usuário comum, ausência de `.git` e socket Docker no container, estado temporário gravável e compilação e execução de um programa mínimo, terminando com `toolchain smoke passed`.

A primeira tentativa revelou `/tmp` sem permissão de execução. O runner passou a declarar `exec` nesse tmpfs para permitir executar testes e binários compilados. O Dockerfile recebeu digest padrão válido para eliminar o aviso de argumento vazio. O novo build e smoke test passaram. Sintaxe Bash e diff foram verificados. A fase zero ainda depende do pacote Rust mínimo e seus testes.

O assunto do commit desta validação é `fix: validate disposable docker toolchain execution`.
