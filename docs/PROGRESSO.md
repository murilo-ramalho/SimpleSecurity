# Progresso do desenvolvimento

## Ambiente de desenvolvimento

Entrega inicial de `.gitignore`, `.dockerignore`, Dockerfile Arch com Rust, runner local e documentação. O código-fonte é copiado para a imagem sem `.git` e dados locais. O runner configura execução descartável sem montagens do host.

Verificações realizadas nesta entrega incluem `bash -n scripts/dev.sh docker/entrypoint.sh`, `git diff --check` e consulta das regras de ignore. A sintaxe dos scripts foi aprovada.

A tentativa de `scripts/dev.sh smoke` encerrou com erro claro de daemon Docker indisponível ou acesso negado. `docker pull archlinux:base-devel` também encontrou acesso negado ao socket e `sudo -n docker pull archlinux:base-devel` exigiu senha. Não foi possível construir ou executar a imagem neste ambiente. Nenhum teste Rust ou aplicação foi executado no host. A validação em container permanece pendente até haver acesso ao daemon.

O assunto do commit desta entrega é `build: add disposable docker development environment`. A fase zero continua parcial, pois ainda faltam validação real da imagem e pacote Rust mínimo.
