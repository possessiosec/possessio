# Cost per application at the edge (BK-CD92)

**English** · [Português (Brasil)](README.pt-BR.md)

What grows with the number of applications behind one edge, measured with 10, 50 and 100 applications. See
[apps-ceiling.md](../../../spec/suite/apps-ceiling.md) for why the ceiling is 128.

## Method

`measure.sh` runs only inside a VM of its own, never on the Docker of a work machine. It accepts a dedicated Linux VM
marked with `/etc/possessio-lab-medicao` (written by whoever created the VM for this run) using its local Docker, or
the colima profile `apps-teto` (2 CPUs, 4 GiB); anything else is refused.

```sh
colima start apps-teto --cpus 2 --memory 4 --mount "$(pwd):w"
docker context use colima-apps-teto
sh deploy/lab/apps-ceiling/measure.sh 10 50 100
colima stop apps-teto && colima delete -f apps-teto
```

For each N it writes an `apps.env` of N applications in `enforce` without relay, then:

1. renders it with `apps.sh render` under `busybox` (sh, awk, sed and grep without GNU) and checks the output is byte
   for byte the same as the render on the machine running the script (BSD awk on macOS);
2. checks the rendered `envoy.yaml` with `envoy --mode validate`, using the Envoy pinned in the production compose;
3. starts that Envoy with the rendered file and measures the time from its first log line to `starting main dispatch
   loop` (with `--disable-hot-restart`, as in production, a reload is a new container, so this is the reload time)
   and the container memory 5 s later.

The gate's share is measured apart, on the host, with 2 cores:

```sh
cd go && GOMAXPROCS=2 go test -run '^$' -bench AppsCeilingParse -benchmem ./gate/
```

It renders the same applications and times `ParseConfig` on the `possessio-gate.json` that `apps.sh` wrote.

Not measured here: the gate and WAF processes' resident memory, traffic, and the relays (one container per
application, 64 MiB limit each).

## Results

Pending: the run waits for a quiet machine. Raw output goes to `results/<UTC>.txt`.
