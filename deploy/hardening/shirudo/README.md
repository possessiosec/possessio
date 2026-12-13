# The suite's Shirudo upatches (full protected base)

**English** · [Português (Brasil)](README.pt-BR.md)

Decision: [S-0053](../../../spec/suite/adr/S-0053-protected-base.md) · BK-PB requirements in
[protected-base.md](../../../spec/suite/protected-base.md).

The edge and gate machine only receives Possessio on a protected base. With Shirudo, the base is full when
`shirudo status --check` confirms the chain and these two upatches are loaded; `install.sh` checks both and refuses
without them.

| Upatch | Hook | What it stops |
|---|---|---|
| `possessio-edge-exec` | LSM `bprm_check_security` | Envoy, the gate and the WAF executing any program (the shell a network exploit would try to open) |
| `possessio-edge-egress` | LSM `socket_connect` | Envoy, the gate and the WAF connecting outside loopback, the Docker networks and the host's destinations (reverse shell, second-stage download) |

The edge process is recognised by its executable's file name (`mm->exe_file`), not by `comm`, which an attacker can
change without executing anything. Both refuse with `EPERM` before the effect, without killing the process.

## Build, sign and load

The suite does not sign upatches for you: a signing key is trusted by every host that trusts it, so it belongs to
the operator (ML-DSA-87, `shirudo genkey`). The commands follow the Shirudo project's documentation, which is still
pre-release; check them against the installed version.

```bash
# host destinations besides loopback and Docker (legacy backend 10.20.0.0/16, KMS proxy 192.168.10.5)
EXTRA='{ {0x0a140000, 16}, {0xc0a80a05, 32} }'
shirudo build possessio-edge-exec.bpf.c -o possessio-edge-exec.upatch
shirudo build possessio-edge-egress.bpf.c -DPOSSESSIO_EGRESS_EXTRA="$EXTRA" -o possessio-edge-egress.upatch
# ship an observing version before the refusing one, as the Shirudo project recommends
shirudo upatch load possessio-edge-exec.upatch
shirudo upatch load possessio-edge-egress.upatch
shirudo upatch list
shirudo status --check && sudo deploy/container/install.sh check
```

Shirudo's requirements today (project documentation): a kernel with the signed BPF loader ABI and the patches the
project carries, TPM 2.0 (a software TPM in a VM), UKI boot under Secure Boot and systemd 256 or newer. No
distribution kernel meets them yet, which is why the installer accepts the provisional base (Tetragon) until then.

On a Shirudo host Tetragon cannot load policies (unsigned BPF loads are refused); containment comes only from these
upatches and `install.sh` refuses `--tetragon` there.

## Legacy web server (optional)

When the operator protects a legacy web server with Shirudo, two more upatches contain a web shell or a command
injection there (BK-PB09). The web server is `apache2`, `httpd`, `nginx`, `lighttpd`, `php-fpm*` or `php-cgi*`, and
the rule covers it and every process descending from it. The Possessio sensor on that host uses no eBPF and works the
same with or without them.

| Upatch | Hook | What it stops |
|---|---|---|
| `possessio-legacy-web-exec` | LSM `bprm_check_security` | Executing any program not in the build-time list (shell, `id`, `curl`, interpreters) |
| `possessio-legacy-web-egress` | LSM `socket_connect` | Connecting outside loopback, the private networks and the build-time list |

```bash
# the application shells out to ping and sends mail; /bin/sh is dash on Debian and Ubuntu
shirudo build possessio-legacy-web-exec.bpf.c -DPOSSESSIO_LEGACY_EXEC_ALLOW='{ "dash", "ping", "sendmail" }' -o possessio-legacy-web-exec.upatch
# public resolver 200.177.10.10 besides loopback and the private networks
shirudo build possessio-legacy-web-egress.bpf.c -DPOSSESSIO_LEGACY_EGRESS_EXTRA='{ {0xc8b10a0a, 32} }' -o possessio-legacy-web-egress.upatch
```

With an empty list no exec is allowed. Find what the application runs before building: PHP `mail()`, piped logs
(`rotatelogs`) and CGI go through the shell. Leave the shell off the list when the application does not need it.
Most legacy servers run releases older than Shirudo's requirements; the sensor's daily report says whether the host
is ready and which supported release to move to.
