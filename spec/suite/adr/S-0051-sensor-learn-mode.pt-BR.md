# S-0051 · Modo de aprendizado do sensor: AppArmor em complain e auditd no tracer, a console monta o perfil e o administrador aplica

[English](S-0051-sensor-learn-mode.md) · **Português (Brasil)**

- Situação: **aceita** (registra a decisão do mantenedor de que a console confere e gera o comando e nunca escreve no servidor, e o administrador aplica o enforce no servidor; as demais escolhas são da especificação e podem ser revistas) · implementa os níveis L2 e L3 do S-0031 e muda o ponto 3 dele · especificação [sensor-learn.pt-BR.md](../sensor-learn.pt-BR.md)
- Contexto: o mantenedor pediu um modo opcional do sensor de servidor legado, com root como o fence, que coloque o processo da aplicação web sob um perfil AppArmor em modo complain, use o auditd para programas iniciados, conexões de saída e escritas fora dos lugares esperados, mande os eventos à console para montar um perfil positivo numa janela que cubra as rotinas raras, e depois deixe o administrador aplicar em enforce no servidor. Um shell aberto pelo runtime da aplicação precisa ser alerta forte já durante o aprendizado. No RHEL e no CentOS um equivalente em SELinux precisa ao menos ficar especificado. O mantenedor decidiu que a console confere e gera o comando, e **nunca escreve no servidor**.
- Decisão:
  1. O modo fica no `possessio-tracer`, opcional, só Linux. `learn-start`, `learn-stop`, `enforce` e `rollback` rodam como root no terminal; o serviço `run` só lê logs, com `CAP_DAC_READ_SEARCH` e `CAP_SYS_PTRACE`.
  2. O tracer tem chave e cadeia de envelopes próprias, spool e mTLS até o coletor, como o `possessio-heal`, em vez de passar as observações ao sensor por um socket local como o S-0031 desenhou. O sensor fica como está.
  3. **Desvio do ponto 3 do S-0031**: a console não assina, não empurra e não serve ordens ao tracer. Confere a prontidão, monta um perfil determinístico, entrega o arquivo só para o hash que o administrador viu e imprime o comando; o administrador aplica com o tracer, que confere o hash e a estrutura do perfil, pede o nome do sujeito e guarda uma cópia de retorno.
  4. Prontidão: 35 dias em complain, 14 dias quietos, nenhuma interrupção, toda tarefa agendada da conta vista rodando, e decisão de uma pessoa com motivo em todo item marcado e alerta forte. Um comando antecipado exige administrador e motivo, e fica registrado.
  5. Anexo pela unidade para runtimes compartilhados (vários serviços JVM sobre um mesmo binário `java`); o perfil de enforce mantém o anexo do aprendizado.
  6. SELinux no RHEL e no CentOS: especificado (domínio permissivo novo só para sujeito sem confinamento, impresso e nunca carregado pelo tracer; `auditallow` para sujeito confinado; nunca permissivo global), não construído; a primeira versão aprende ali só com auditd.
- Alternativas rejeitadas:
  - A console busca ou empurra ordens assinadas ao tracer (ponto 3 do S-0031): o mantenedor escolheu que a console nunca escreve no servidor.
  - Aprender no próprio sensor: exigiria root e quebraria o S-0016.
  - Só anexo por caminho: confina todo serviço de um runtime compartilhado.
  - SELinux permissivo global, ou tornar permissivo um domínio confinado, para aprender: enfraquece o que está em vigor.
- Consequências: mais um binário privilegiado opcional no servidor do cliente (ameaças ST-580 a ST-599); este modo não impõe seccomp nem egresso; o enforce depende de uma pessoa rodar um comando no servidor. Números: BK-AP01..AP40, NT-126..NT-145, ST-580..ST-599.
