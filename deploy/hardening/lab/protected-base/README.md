# Protected base lab (S-0053)

**English** · [Português (Brasil)](README.pt-BR.md)

Shows the protected base stopping a network attack against the edge. The `vuln-edge` target is an HTTP/2 (h2c) server
with two planted flaws that stand in for an unknown bug that becomes code execution ("http2shell"): one header
runs a fixed command in a shell and another makes the process connect back to the attacker. The command is a
constant and the destinations (`atacante`, `par`) come from `lab.sh` when it starts the container; nothing in the
request becomes a command or an address, because the lab measures the exec and the outbound connection, not the
injection. It runs as `/usr/local/bin/envoy`, the
real Envoy path, so the base recognises it as an edge process. Lab only.

```bash
./lab.sh up              # dedicated Colima VM (2 CPUs, 3 GiB) and the target
./lab.sh fase sem-base   # then: monitor, enforce
./lab.sh lsm-bpf         # once: BPF compiler and bpf in the VM's LSM list
./lab.sh fase upatch
./lab.sh fase legado     # legacy web server with and without the legacy upatches
./lab.sh stop            # or down to delete the VM
```

## Result (Ubuntu 24.04, kernel 6.8, arm64, Tetragon 1.6)

| Phase | Shell from the exploit | Connection to the attacker (outside allowed networks) | Edge afterwards | Allowed peer (Docker network) |
|---|---|---|---|---|
| No base | opened (`uid=65532`) | made, with data | up | — |
| Provisional, monitor | opened, event recorded | made, event recorded | up | — |
| Provisional, enforce | killed at exec (Sigkill) | process killed at `connect`; the attacker saw the TCP handshake but no data | restarted (exit 137) | connects |
| Upatches (BPF LSM) | refused: `operation not permitted` | refused before the SYN: `operation not permitted` | up | connects |

The provisional base (Tetragon) stops the shell and any data, but kills the process: the attacker can take the edge
down on every attempt, and the TCP handshake reaches them before the Sigkill. The upatches refuse with `EPERM` before
the effect, without taking the edge down and without a SYN going out. It is the same source Shirudo loads, attached
here as a plain BPF LSM **without** the signed chain, the TPM and the signed-loader kernel Shirudo requires; the proof
on real Shirudo waits for that kernel.

## Legacy web server (phase `legado`)

`vuln-legacy` is a PHP site on Apache with a command injection (the address of a ping page goes straight to the
shell) and a planted web shell that connects out from inside Apache. Built with the lab list: `dash` and `ping`
allowed (the legitimate function uses both), only loopback and the Docker networks as destinations.

| Attempt | No base | Legacy upatches (BPF LSM) |
|---|---|---|
| Legitimate ping | works | works |
| Injected `id; cat /etc/hostname` | runs as `www-data` | both refused: `Operation not permitted` |
| Injected interpreter (`php -r`) | runs | refused: `Operation not permitted` |
| Web shell connects to the attacker | connects, sends data | refused: `Operation not permitted` |
| Web shell to an allowed peer (Docker network) | connects | connects |
| Apache afterwards | up | up |
