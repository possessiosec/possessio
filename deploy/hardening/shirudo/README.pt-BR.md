# Upatches do Shirudo da suíte (base protegida completa)

[English](README.md) · **Português (Brasil)**

Decisão: [S-0053](../../../spec/suite/adr/S-0053-protected-base.pt-BR.md) · requisitos BK-PB em
[protected-base.pt-BR.md](../../../spec/suite/protected-base.pt-BR.md).

A máquina da borda e do gate só recebe o Possessio sobre uma base protegida. Com o Shirudo, a base é completa quando
`shirudo status --check` confirma a cadeia e estas duas upatches estão carregadas; o `install.sh` confere as duas
coisas e recusa sem elas.

| Upatch | Gancho | O que barra |
|---|---|---|
| `possessio-edge-exec` | LSM `bprm_check_security` | Envoy, gate e WAF executando qualquer programa (o shell que um exploit de rede tentaria abrir) |
| `possessio-edge-egress` | LSM `socket_connect` | Envoy, gate e WAF conectando fora do loopback, das redes do Docker e dos destinos do host (shell reverso, download do segundo estágio) |

O processo da borda é reconhecido pelo nome do executável (`mm->exe_file`), não pelo `comm`, que o atacante troca
sem executar nada. As duas recusam com `EPERM` antes do efeito, sem matar o processo.

## Gerar, assinar e carregar

A suíte não assina upatches por você: a chave que assina vale para todo host que confia nela, então ela é do
operador (ML-DSA-87, `shirudo genkey`). Os comandos abaixo seguem a documentação do projeto Shirudo, que ainda é
pré-lançamento; confira na versão instalada.

```bash
# destinos do host além do loopback e do Docker (backend legado 10.20.0.0/16, proxy do KMS 192.168.10.5)
EXTRA='{ {0x0a140000, 16}, {0xc0a80a05, 32} }'
shirudo build possessio-edge-exec.bpf.c -o possessio-edge-exec.upatch
shirudo build possessio-edge-egress.bpf.c -DPOSSESSIO_EGRESS_EXTRA="$EXTRA" -o possessio-edge-egress.upatch
# publique observando antes de recusar (o Shirudo recomenda uma versão que só conta antes da que recusa)
shirudo upatch load possessio-edge-exec.upatch
shirudo upatch load possessio-edge-egress.upatch
shirudo upatch list
shirudo status --check && sudo deploy/container/install.sh check
```

Requisitos do Shirudo hoje (documentação do projeto): kernel com a ABI de carregador BPF assinado e os patches que o
projeto carrega, TPM 2.0 (em VM, TPM de software), boot por UKI com Secure Boot e systemd 256 ou mais novo. Nenhum
kernel de distribuição atende ainda; por isso o instalador aceita a base provisória (Tetragon) até lá.

Num host com Shirudo o Tetragon não carrega políticas (carga BPF não assinada é recusada); a contenção é só por estas
upatches e o `install.sh` recusa `--tetragon` ali.

## Servidor web legado (opcional)

Quando o operador protege um servidor web legado com o Shirudo, mais duas upatches contêm ali um web shell ou uma
injeção de comando (BK-PB09). O servidor web é `apache2`, `httpd`, `nginx`, `lighttpd`, `php-fpm*` ou `php-cgi*`, e a
regra vale para ele e para tudo que descende dele. O sensor do Possessio nesse host não usa eBPF e funciona igual com
ou sem elas.

| Upatch | Gancho | O que barra |
|---|---|---|
| `possessio-legacy-web-exec` | LSM `bprm_check_security` | Executar qualquer programa fora da lista da compilação (shell, `id`, `curl`, interpretadores) |
| `possessio-legacy-web-egress` | LSM `socket_connect` | Conectar fora do loopback, das redes privadas e da lista da compilação |

```bash
# a aplicação chama o ping pelo shell e manda e-mail; /bin/sh é dash no Debian e no Ubuntu
shirudo build possessio-legacy-web-exec.bpf.c -DPOSSESSIO_LEGACY_EXEC_ALLOW='{ "dash", "ping", "sendmail" }' -o possessio-legacy-web-exec.upatch
# resolvedor público 200.177.10.10 além do loopback e das redes privadas
shirudo build possessio-legacy-web-egress.bpf.c -DPOSSESSIO_LEGACY_EGRESS_EXTRA='{ {0xc8b10a0a, 32} }' -o possessio-legacy-web-egress.upatch
```

Com a lista vazia nenhum exec passa. Descubra o que a aplicação executa antes de gerar: `mail()` do PHP, logs por pipe
(`rotatelogs`) e CGI passam pelo shell. Deixe o shell fora da lista quando a aplicação não precisa dele. A maioria
dos legados roda versões mais antigas que os requisitos do Shirudo; o relatório diário do sensor diz se o host está
pronto e para qual versão suportada migrar.
