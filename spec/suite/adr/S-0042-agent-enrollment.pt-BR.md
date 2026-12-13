# S-0042 · Matrícula de agentes pela console: código de uso único, aprovação do admin, chaves nascidas no servidor

[English](S-0042-agent-enrollment.md) · **Português (Brasil)**

- Status: **proposto** 2026-11-30 (o mantenedor pediu que os pacotes do servidor legado saiam da console, atrelados a ela, depois que a máquina da proteção estiver no ar); aguardando o aceite do mantenedor
- Contexto: a chave pública do sensor era cadastrada à mão no coletor, uma lacuna conhecida; a console não tinha como trazer um servidor novo.
- Decisão: [agent-enrollment.pt-BR.md](../agent-enrollment.pt-BR.md), `BK-AE01..AE08`. Um admin da console cria um código de uso único; `possessio-sensor enroll` gera as chaves no servidor e pede ao coletor; um admin aprova com a impressão da chave; o coletor registra a chave e, se configurado, assina um certificado de cliente de 30 dias com uma CA mínima. Console e coletor compartilham um diretório; a console nunca registra nem guarda chaves.
- Alternativas rejeitadas: a console receber os pedidos (ela fica no loopback, os servidores não a alcançam); matrícula sem aprovação só com o código (um código vazado bastaria); chave pré-compartilhada no pacote (um vazamento serve para todos os servidores).
- Consequências: com a matrícula ligada, o coletor verifica certificado de cliente se houver e exige por caminho. Ameaças ST-383 a ST-389.
- Risco residual: uma console tomada consegue aprovar uma fonte de dados falsa; a chave da CA mínima no host do coletor. Pendências: emissão pelo possessio-pki/step-ca; renovação.
