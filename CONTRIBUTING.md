# Desenvolvimento e contribuição

Obrigado pelo interesse no SimpleSecurity. O projeto está em implementação inicial. O pacote Rust, a CLI de ajuda e os primeiros testes já existem. As auditorias e instruções de instalação para usuários ainda estão em desenvolvimento.

## Antes de contribuir

Consulte o [README](README.md), o [guia de verificações](docs/VERIFICACOES.md) e o [plano](docs/PLANO.md). Para mudanças maiores, descreva o problema e a proposta em uma issue ou discussão antes de investir na implementação. Para erros pequenos e melhorias de documentação, uma contribuição direta é bem-vinda.

## Método de desenvolvimento

Use TDD simples: escreva um teste para o comportamento desejado, confirme que ele falha, implemente a mudança e refatore com os testes passando. Mantenha testes automatizados abrangentes e significativos para funcionalidades, falhas, segurança e regressões. Para alterações apenas documentais, aplique verificações proporcionais.

## Ambiente e testes

Durante o desenvolvimento, testes e aplicação devem rodar em Docker descartável. O ambiente e o runner local serão a primeira entrega, conforme o [plano](docs/PLANO.md). Não executar a aplicação contra o host, nem compartilhar seus serviços, dispositivos ou diretórios pessoais com o container. Registrar limitações das integrações que exigem systemd ou firewall de uma instalação completa.

O projeto usa Rust e Cargo, com foco inicial no Arch Linux. As versões suportadas e instruções de instalação para usuários serão definidas depois da validação das integrações. A suíte atual contém 32 testes para ajuda, configuração e execução sequencial de subprocessos. Os testes mais recentes do executor ainda precisam passar pela validação completa em Docker antes de essa etapa ser considerada concluída.

Os testes automatizados deverão simular ferramentas e subprocessos, usando diretórios temporários, configurações de teste e ambientes isolados. Teste a configuração padrão e a detecção de dependências, incluindo instalação simulada, consentimento, recusa, falha e modo não interativo. Nunca instale pacotes reais nos testes. Cada opção de configuração deverá ter cobertura para seus padrões, valores válidos e inválidos e efeitos relevantes. Nunca modifique configurações reais, serviços, assinaturas, relatórios ou arquivos pessoais do usuário durante testes automatizados. Testes de integração reais e privilegiados deverão ser opcionais, explícitos e isolados; testes manuais em Arch deverão validar integrações reais, permissões, montagens, interrupções e o ciclo de vida do daemon do ClamAV. Ao contribuir, informe o que foi testado e limitações conhecidas.

## Organização prevista

A CLI e a interface de terminal, configurações, executor de subprocessos, relatórios e adaptadores das ferramentas terão responsabilidades separadas. A estrutura proposta está no [plano](docs/PLANO.md). Prefira código direto, dependências mínimas e mensagens compreensíveis.

Para integrar uma ferramenta, documente sua finalidade, versões testadas, dependências, comandos e opções com referências oficiais, privilégios, possíveis efeitos no sistema, interpretação dos códigos de saída e limitações. Adicione testes para falhas relevantes e resultados parciais. Não classifique avisos genéricos como invasão.

A configuração deverá permitir personalizar as opções suportadas das ferramentas sem sobrescrever suas configurações existentes. Documente padrões, validação, precedência, conflitos e efeitos; não aceite argumentos arbitrários ou perigosos.

## Envio de alterações

1. Prepare uma alteração com escopo claro.
2. Faça a alteração e atualize a documentação afetada.
3. Execute os testes disponíveis e registre os resultados; explique qualquer verificação que não tenha sido possível.
4. Revise o diff e crie um commit local focado, registrando as evidências da entrega. Neste ambiente, preserve a branch atual e mantenha as alterações locais, sem push ou criação de workflows.

Não inclua relatórios reais, registros de autenticação, credenciais ou outros dados sensíveis em issues, testes ou pull requests. Para vulnerabilidades do projeto, siga a [política de segurança](SECURITY.md).

Use mensagens de commit claras, preferencialmente Conventional Commits, como `docs: describe configuration`. Neste ambiente, agentes podem criar commits locais, mas não devem criar branches, workflows nem enviar alterações ao remoto.

O [ambiente Docker](docker/README.md) já possui Dockerfile e runner. Use `scripts/dev.sh build` para preparar a imagem, `scripts/dev.sh smoke` para verificar a toolchain, `scripts/dev.sh fmt` para formatar dentro do container e `scripts/dev.sh check` para executar formatação, Clippy e os testes. `scripts/dev.sh run --help` executa a CLI no container. Docker é obrigatório durante o desenvolvimento; não execute testes nem a aplicação Rust diretamente no host para contornar uma indisponibilidade do daemon.
