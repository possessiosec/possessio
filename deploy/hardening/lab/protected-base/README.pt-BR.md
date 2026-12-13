# Lab da base protegida (S-0053)

[English](README.md) · **Português (Brasil)**

Mostra a base protegida barrando um ataque de rede contra a borda. O alvo `vuln-edge` é um servidor HTTP/2 (h2c) com
dois defeitos plantados que simulam uma falha desconhecida que vira execução de código ("http2shell"): um cabeçalho
que executa um comando fixo num shell e outro que faz o processo conectar no atacante. O comando é constante e os
destinos (`atacante`, `par`) vêm do `lab.sh` ao subir o contêiner; nada do pedido vira comando nem endereço, porque o
laboratório mede o exec e a conexão de saída, não a injeção. Ele roda como `/usr/local/bin/envoy`, o mesmo
caminho do Envoy real, para a base o reconhecer como processo da borda. Só para laboratório.

```bash
./lab.sh up              # VM Colima própria (2 CPUs, 3 GiB) e o alvo
./lab.sh fase sem-base   # depois: monitor, enforce
./lab.sh lsm-bpf         # uma vez: compilador BPF e bpf na lista de LSMs da VM
./lab.sh fase upatch
./lab.sh fase legado     # servidor web legado sem e com as upatches do legado
./lab.sh stop            # ou down para apagar a VM
```

## Resultado (Ubuntu 24.04, kernel 6.8, arm64, Tetragon 1.6)

| Fase | Shell pelo exploit | Conexão ao atacante (fora das redes permitidas) | Borda depois | Par permitido (rede do Docker) |
|---|---|---|---|---|
| Sem base | abriu (`uid=65532`) | feita, com dados | no ar | — |
| Provisória, monitor | abriu, evento registrado | feita, evento registrado | no ar | — |
| Provisória, enforce | morta no exec (Sigkill) | processo morto no `connect`; o atacante viu o aperto de mão TCP, mas nenhum dado | reiniciada (saída 137) | conecta |
| Upatches (BPF LSM) | recusada: `operation not permitted` | recusada antes do SYN: `operation not permitted` | no ar | conecta |

Leituras:

- Sem base, o exploit rende shell e canal de volta ao atacante, mesmo com o processo sem root.
- A base provisória (Tetragon) impede o shell e o envio de dados, mas mata o processo: o atacante derruba a borda a
  cada tentativa, e o aperto de mão TCP chega a ele antes do Sigkill.
- As upatches recusam a ação com `EPERM` antes do efeito, sem derrubar a borda e sem SYN para fora. É a mesma fonte
  que o Shirudo carrega; aqui ela foi anexada como BPF LSM comum, **sem** a cadeia assinada, o TPM e o kernel com a
  ABI de carregador assinado que o Shirudo exige. A prova com o Shirudo real fica pendente desse kernel.

## Servidor web legado (fase `legado`)

`vuln-legacy` é um site PHP no Apache com injeção de comando (o endereço de uma página de ping vai direto para o
shell) e um web shell plantado que conecta para fora de dentro do Apache. Gerado com a lista do lab: `dash` e `ping`
liberados (a função legítima usa os dois), só loopback e as redes do Docker como destino.

| Tentativa | Sem base | Upatches do legado (BPF LSM) |
|---|---|---|
| Ping legítimo | funciona | funciona |
| Injeção `id; cat /etc/hostname` | roda como `www-data` | os dois recusados: `Operation not permitted` |
| Injeção de interpretador (`php -r`) | roda | recusado: `Operation not permitted` |
| Web shell conecta no atacante | conecta e manda dados | recusado: `Operation not permitted` |
| Web shell para par permitido (rede do Docker) | conecta | conecta |
| Apache depois | no ar | no ar |
