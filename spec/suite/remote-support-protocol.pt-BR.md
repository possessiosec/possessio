# Suporte remoto: protocolo

[English](remote-support-protocol.md) · **Português (Brasil)**

Decisão: [S-0069](adr/S-0069-remote-support.pt-BR.md). Requisitos: [console.pt-BR.md §4d](console.pt-BR.md#4d-suporte-remoto). Lado do servidor: `go/rsupport`, `possessio-support-bridge`.

Esta página descreve o que um cliente precisa fazer para chegar a uma sessão de suporte remoto. Qualquer cliente SSH com transporte WebSocket funciona; nenhuma ferramenta específica é exigida.

## 1. O que o administrador manda

Depois que um administrador liga o suporte remoto, a console mostra um comando de acesso com três valores:

- o endereço de acesso, `https://<host público>/s/<segredo>`, em que `<segredo>` tem 22 caracteres base64url (128 bits);
- o id da sessão `<sid>` (tirado do comentário `possessio-<sid>` da chave pública colada);
- a impressão digital da host key, `SHA256:<base64>`, no formato do OpenSSH.

A conta é sempre `possessio-support`. A única credencial aceita é a metade privada da chave pública `ssh-ed25519` que o administrador colou.

O comando de acesso é o código de acesso de um chamado: precisa ser usado dentro da janela que o administrador escolheu (5 a 60 minutos, 15 por padrão). Se nenhum cliente entrar até lá, a sessão acaba e o endereço deixa de responder; o administrador liga de novo e manda um comando novo. Depois que um cliente entrou, a sessão dura o tempo dela.

## 2. Transporte

1. Abra um WebSocket (RFC 6455) para o endereço de acesso com `wss://` (`ws://` só em loopback). Não é preciso `Origin` nem subprotocolo. Qualquer outro caminho, ou segredo errado, responde `404`.
2. Toda mensagem WebSocket é um quadro **binário**. Os bytes de todos os quadros, em ordem, são o fluxo SSH bruto (RFC 4253) em cada sentido: a linha de versão e depois os pacotes binários. A divisão em quadros não tem significado.
3. O lado do servidor fecha o WebSocket quando a sessão acaba.

## 3. SSH

- Versão do servidor: `SSH-2.0-PossessioSupport`.
- Troca de chaves: `mlkem768x25519-sha256`, `curve25519-sha256` ou `curve25519-sha256@libssh.org`. As três mandam a host key em claro no `SSH_MSG_KEX_ECDH_REPLY` do servidor (mensagem 31), como a primeira `string` (`K_S`), antes do `SSH_MSG_NEWKEYS`.
- Host key: Ed25519, nova a cada sessão. **O cliente precisa conferir que o SHA-256 de `K_S` (base64 sem preenchimento) é igual à impressão digital que o administrador mandou, e parar se não for.** Um cliente que repassa o fluxo pode fazer isso lendo os pacotes do servidor até a mensagem 31 antes de repassá-los; o OpenSSH puro pode fazer com uma linha de `known_hosts` montada com a chave inteira, ou comparando a impressão que ele mostra.
- Autenticação: só `publickey`, usuário `possessio-support`, 3 tentativas.
- Canais: só `session`, com `pty-req`, `window-change`, `shell` e `exec`. Encaminhamento de porta (local e remoto), de agente e de X11, `env` e subsistemas (`sftp`) são recusados.
- Cada `exec` roda como `/bin/bash -c <comando>` na home da conta. O código de saída vem como `exit-status`.
- No nível "ajustes", um `exec` que começa com `sudo` e não chama o `possessioctl` espera até 5 minutos que um administrador aprove uma vez; enquanto isso o cliente recebe uma linha no stderr. Em "só leitura" o mesmo vale para qualquer `sudo`. `possessio-elevate "<motivo>" [comando]` pede uma elevação temporária do mesmo jeito. Enquanto houver elevação, `sudo` roda direto; quando ela acaba, os comandos em execução são fechados sem código de saída. Pedido recusado ou expirado sai com código 1. Só a primeira palavra de um `exec` é conferida: um `sudo` dentro de uma linha de shell maior encontra a regra de sudo do próprio sistema, que o recusa em "só leitura". Linhas digitadas num `shell` interativo são gravadas mas não conferidas; o pedido sai de um `exec` (uma segunda conexão com `possessio-elevate "<motivo>"`); liberado, o `sudo` funciona também no shell aberto.

## 4. Exemplo com OpenSSH e uma ferramenta WebSocket genérica

```
ssh -i <chave privada> -o IdentitiesOnly=yes -o User=possessio-support \
    -o ProxyCommand='websocat --binary wss://<host público>/s/<segredo>' \
    -o HostKeyAlias=possessio-<sid> -o StrictHostKeyChecking=ask possessio-<sid>
```

Compare a impressão que o OpenSSH mostra na primeira conexão com a que o administrador mandou antes de digitar `yes`.

## 5. O que o servidor grava

Cada comando, cada linha digitada num shell e toda a saída vão para a gravação da sessão antes de rodar ou sair; pedidos, decisões e recusas também. O administrador vê tudo ao vivo e a gravação é assinada quando a sessão acaba.
