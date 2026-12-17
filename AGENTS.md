# Orientações para agentes

## Projeto

O SimpleSecurity é um projeto open source simples e utilizável, implementado em Rust com Cargo. Preserve os objetivos, limites de segurança e decisões registrados no README e em `docs/`. Prefira soluções legíveis, pequenas e fáceis de manter, sem dependências ou abstrações desnecessárias.

## Desenvolvimento e testes

- Execute os testes e a aplicação durante o desenvolvimento somente em Docker descartável, conforme `docs/PLANO.md`. Não execute auditorias no host. Não use containers privilegiados, namespaces do host ou montagens de seus diretórios pessoais, dispositivos e sockets.
- Comprove cada entrega com testes e uma execução controlada, registre comandos, resultados e limitações e crie commits locais progressivos após revisão. Não declare validado em Docker um comportamento que dependa de um sistema Arch completo.

- Use TDD simples: escreva primeiro um teste que expresse o comportamento, observe a falha, implemente a menor mudança necessária e refatore mantendo os testes passando. Para documentação ou mudanças que não tenham comportamento executável, faça verificações proporcionais.
- Mantenha uma suíte automatizada abrangente para comportamentos relevantes, falhas, segurança e regressões; priorize testes significativos em vez de repetir detalhes da implementação.
- Os testes devem ser executáveis automaticamente e isolados do computador do usuário. Use diretórios temporários, arquivos de configuração de teste, ambientes controlados e ferramentas ou subprocessos simulados. Nunca altere configurações reais, serviços, assinaturas, relatórios ou arquivos pessoais durante testes automatizados.
- Cubra com testes, em ambiente isolado, cada opção de configuração oferecida e seus valores inválidos, padrões e efeitos relevantes. Testes de integração reais e privilegiados devem ser explícitos, opcionais e isolados; não os execute automaticamente contra o sistema do usuário.
- Execute as verificações adequadas à mudança e relate resultados e limitações. Documente como executar os testes quando existirem.

## Configuração e segurança

- Detecte ferramentas ausentes antes da execução e ofereça instalação explícita quando houver um método suportado e validado. Nunca instale silenciosamente; informe pacote, comando e necessidade de privilégios. Se o usuário recusar ou a instalação falhar, registre e prossiga com verificações independentes.
- Forneça configuração padrão documentada e válida; permita personalização. Registre acompanhamento local dos subprocessos (estado, duração, saída e erro) sem telemetria enviada a terceiros.
- Permita que o usuário configure de forma simples as ferramentas e suas opções suportadas, preservando as configurações próprias já existentes desses aplicativos. Documente opções, padrões, validação, precedência e efeitos.
- Não sobrescreva configurações do sistema nem altere configurações de segurança automaticamente. Não passe opções arbitrárias não validadas ou perigosas às ferramentas. Identifique capacidades indisponíveis ou conflitos em vez de alterar silenciosamente o comportamento.
- Execute a aplicação principal sem privilégios administrativos; solicite privilégios somente aos subprocessos necessários. Preserve as restrições de privacidade, escopo e relatórios descritas na documentação.

## Documentação e contribuição

- Mantenha README e documentação de uso, desenvolvimento e segurança atualizados com o comportamento real; identifique claramente funcionalidades planejadas e limitações.
- Use boas práticas de projeto open source para código, documentação, testes e contribuições: mudanças focadas, instruções reproduzíveis, comunicação clara e exemplos verificados. Consulte a documentação oficial das ferramentas antes de implementar seus comandos.
- Use mensagens de commit claras e concisas, preferencialmente no formato Conventional Commits (por exemplo, `docs: describe configuration`).

## Git e automação

- É permitido inspecionar o Git e criar commits locais automaticamente quando apropriado. Revise as mudanças antes de incluí-las e não inclua alterações preexistentes do usuário sem autorização.
- Não crie branches novas, não crie workflows de automação e não faça push para origin ou outro remoto.
