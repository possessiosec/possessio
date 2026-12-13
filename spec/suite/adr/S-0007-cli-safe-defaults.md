# S-0007 · CLI with safe defaults

**English** · [Português (Brasil)](S-0007-cli-safe-defaults.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: a generator that produces a working lab in one command is also the fastest way to put lab keys into production. A diagnostic that sends forged headers is an attack tool if pointed anywhere.
- Decision: `init` generates lab material by default, labelled and short-lived, refused by a production gate; the production profile references external secrets and requires KMS; routes start in `enforce`, adoption routes in `monitor` with expiry. `doctor` is read-only; active probes need `--probe`, run only against configured hosts with lab keys and a marker header (BK-L10..L25).
- Rejected alternatives: one profile for everything; `doctor` with probes on by default; generating production keys locally.
- Consequences: production setup takes more steps by design; probe results are recognizable in logs.
