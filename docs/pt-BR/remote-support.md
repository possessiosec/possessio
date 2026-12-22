# Suporte remoto

> English: [../remote-support.md](../remote-support.md)

O suporte remoto deixa a equipe de suporte do Possessio abrir uma sessão SSH no servidor protegido por um tempo limitado, por um endereço HTTPS, sem abrir porta e sem VPN nem conta na Cloudflare. O administrador decide quem entra, em que nível e por quanto tempo, acompanha cada comando ao vivo e pode encerrar a qualquer momento. Regras: [console.pt-BR.md §4d](../../spec/suite/console.pt-BR.md); decisão: [S-0069](../../spec/suite/adr/S-0069-remote-support.pt-BR.md); protocolo: [remote-support-protocol.pt-BR.md](../../spec/suite/remote-support-protocol.pt-BR.md).

## Para o administrador

### Instalar a ponte (baixa uma vez)

A console entrega a ponte ao servidor uma vez, por um link de uso único:

Na instalação padrão a console já vem pronta: o pacote assinado vem dentro da release e o passo 1 está feito. A ponte nunca é instalada sozinha, porque roda como root: até você fazer os passos 2 e 3 não há por onde entrar. O servidor também precisa do `cloudflared` (o pacote oficial da Cloudflare) para o túnel; o instalador avisa quando ele falta. Para tirar a tela e parar uma ponte já instalada, acrescente `POSSESSIO_REMOTE_SUPPORT=off` ao `/etc/possessio/host.env` e rode `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. A atualização automática da suíte também atualiza a ponte já instalada, depois de conferir a assinatura; ela nunca instala nem liga uma ponte, e uma sessão aberta acaba quando a ponte reinicia.

1. Só fora da instalação padrão: ponha os arquivos assinados da release numa pasta que a console lê (`-remote-support-pkg-dir`): `possessio-remote-support-<versão>.tar.gz`, `possessio-remote-support-install.sh` e os `.sigstore.json` deles. Dê à console uma pasta de estado (`-remote-support-state`):

   ```bash
   possessio-console ... -remote-support-socket /run/possessio/remote-support.sock -remote-support-dir /var/lib/possessio-support \
     -remote-support-state /var/lib/possessio-console/remote-support -remote-support-pkg-dir /opt/possessio/remote-support
   ```

2. Em **Auditoria e integração → Suporte remoto**, em "Pacote da ponte (baixa uma vez)", escolha quanto tempo o link vale (5, 15 ou 60 minutos) e aperte **Gerar link de download de uso único**. A console pede a passkey se a sua entrada tiver mais de 10 minutos.
3. Rode no servidor o comando mostrado. Ele baixa o pacote uma vez, e o instalador confere a assinatura cosign da release antes de instalar qualquer coisa (`--identity`/`--issuer` da release; num servidor instalado com chave fixada o comando não leva nenhum dos dois e o instalador usa essa chave). Ele instala a ponte, grava o token de instalação deste servidor em `/etc/possessio-support/install.json` (0600) e liga o serviço `possessio-support-bridge`.

O link vale uma vez e a tela mostra quem gerou e quem baixou, de qual IP e quando. **Revogar instalação** faz a ponte recusar qualquer sessão dali em diante; um download novo é uma instalação nova.

Opções da ponte (na unidade do serviço):

- `-tunnel quick` (padrão) sobe o `cloudflared` só enquanto a sessão dura e usa o endereço `trycloudflare.com` dele; precisa do `cloudflared` no servidor e de HTTPS de saída, sem conta.
- `-tunnel edge -edge-base https://suporte.exemplo.com.br -listen 127.0.0.1:7443` usa uma rota na sua própria borda do Possessio para uma porta local fixa.
- Num servidor com SELinux em enforcing, a política de contêiner pode recusar o acesso da console ao soquete da ponte (ainda não testado); a tela diz então que a ponte não responde.
- `-ctl` diz qual comando o nível "ajustes" libera (padrão `/usr/local/sbin/possessioctl`); `-log-groups`, os grupos cujos logs a conta pode ler.
- `-remote-support-dir` (console) põe o histórico e as gravações no pacote de suporte.

Ao subir, a ponte remove qualquer conta de suporte que uma queda tenha deixado, antes de tudo. Sem `install.json` ela não sobe.

### Ligar

1. O suporte manda uma linha que começa com `ssh-ed25519`. É uma chave pública, nova para este atendimento.
2. Na console, abra **Auditoria e integração → Suporte remoto** (papel admin).
3. Cole a linha em "Cole a chave que o suporte enviou", escreva o número do chamado e por quanto tempo o código de acesso vale (15 minutos por padrão), o motivo, escolha a duração (30 min, 1 h, 4 h ou 8 h) e o nível, e marque que trechos de log podem passar por uma IA.
4. Aperte **Ligar o suporte remoto**. Copie o comando de acesso mostrado e mande para o suporte. Ele leva o endereço, o nome da sessão e a impressão da host key do servidor. É o código de acesso deste chamado: se o suporte não entrar no tempo escolhido, expira; ligue de novo para um novo, sem novo download. A console pede a passkey se a sua entrada tiver mais de 10 minutos.

### Níveis

| Nível | O que o suporte pode fazer |
|---|---|
| Total (padrão) | root pelo `sudo` enquanto a sessão durar |
| Ajustes | `sudo possessioctl` direto; qualquer outro `sudo` vira pedido que você responde |
| Só leitura | lê logs pelos grupos de log; qualquer `sudo` vira pedido que você responde |

Dá para mudar o nível durante a sessão e prorrogar de 30 em 30 minutos até 8 horas do início.

### Pedidos e elevação temporária

Em "ajustes" e "só leitura", um `sudo` que o nível não libera, ou `possessio-elevate "<motivo>"`, aparece como pedido com o comando exato e o motivo. Você escolhe:

- **Aprovar só este comando**: roda uma vez como root, gravado.
- **Liberar sudo total por 15 min / 30 min / até o fim da sessão**.
- **Recusar**.

Pedido sem resposta em 5 minutos é recusado. A elevação nunca passa do fim da sessão. **Revogar elevação** volta o nível na hora e para os comandos root ainda em execução.

### Encerrar

A sessão acaba quando você aperta **Encerrar agora**, quando o tempo acaba, quando a console fica 30 segundos sem responder, quando o túnel cai ou quando a ponte para. As conexões caem em até 2 segundos, os processos da conta são mortos, a conta, a home e a regra de sudo são apagadas, o túnel para e a gravação é assinada.

### Depois

Cada sessão deixa uma gravação (asciicast) e uma linha no `history.jsonl`, e cada passo fica na trilha de auditoria da console. Para conferir que uma gravação não foi alterada:

```bash
possessio-support-bridge verify -key /var/lib/possessio-support/recording-signing.key.pub /var/lib/possessio-support/recordings/<arquivo>.cast
```

Rode como root: a chave pública é 0600, como a de assinatura. A ponte também só roda programas que consegue conferir (`cloudflared`, `useradd`, `visudo` e o shell): caminho absoluto, ou nome em `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin` ou `/bin` (o `PATH` do ambiente não conta), de root e que ninguém mais grava, num diretório que ninguém mais grava.

## Para a equipe de suporte

- Gere uma chave ed25519 nova para cada atendimento e mande só a linha pública, com o comentário `possessio-<sessão>` se quiser dar nome à sessão.
- Conecte com qualquer cliente SSH capaz de levar SSH dentro de um WebSocket binário até o endereço recebido, usuário `possessio-support`, com essa chave.
- Confira a host key do servidor com a impressão que veio no comando de acesso antes de mandar qualquer coisa; pare se for diferente.
- Para pedir mais direitos, rode `possessio-elevate "<motivo>" [comando]` como comando próprio (uma segunda conexão serve enquanto um shell está aberto) e espere o administrador.
- Apague a chave privada quando o atendimento terminar.
