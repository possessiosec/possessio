# Custo por aplicação na borda (BK-CD92)

[English](README.md) · **Português (Brasil)**

O que cresce com o número de aplicações atrás de uma borda, medido com 10, 50 e 100 aplicações. Ver
[apps-ceiling.pt-BR.md](../../../spec/suite/apps-ceiling.pt-BR.md) para o porquê do teto de 128.

## Método

O `measure.sh` só roda dentro de uma VM própria, nunca no Docker de uma máquina de trabalho. Aceita uma VM Linux
dedicada, marcada com `/etc/possessio-lab-medicao` (escrito por quem criou a VM para esta rodada), com o Docker local
dela, ou o perfil colima `apps-teto` (2 CPUs, 4 GiB); qualquer outra coisa é recusada.

```sh
colima start apps-teto --cpus 2 --memory 4 --mount "$(pwd):w"
docker context use colima-apps-teto
sh deploy/lab/apps-ceiling/measure.sh 10 50 100
colima stop apps-teto && colima delete -f apps-teto
```

Para cada N ele escreve um `apps.env` de N aplicações em `enforce`, sem relay, e então:

1. gera a borda com `apps.sh render` no `busybox` (sh, awk, sed e grep sem GNU) e confere que a saída é igual byte a
   byte à do render na máquina que roda o script (awk BSD no macOS);
2. confere o `envoy.yaml` gerado com `envoy --mode validate`, no Envoy fixado no compose de produção;
3. sobe esse Envoy com o arquivo gerado e mede o tempo do primeiro registro até `starting main dispatch loop` (com
   `--disable-hot-restart`, como em produção, recarregar é subir outro contêiner, então este é o tempo de recarga) e
   a memória do contêiner 5 s depois.

A parte do gate é medida à parte, no host, com 2 núcleos:

```sh
cd go && GOMAXPROCS=2 go test -run '^$' -bench AppsCeilingParse -benchmem ./gate/
```

Ele gera as mesmas aplicações e mede o `ParseConfig` no `possessio-gate.json` que o `apps.sh` escreveu.

Fora desta medida: a memória residente dos processos do gate e do WAF, tráfego, e os relays (um contêiner por
aplicação, limite de 64 MiB cada).

## Resultados

Pendentes: a rodada espera a máquina livre. A saída bruta vai para `results/<UTC>.txt`.
