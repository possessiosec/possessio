# S-0042 · Agent enrollment from the console: single-use code, admin approval, keys born on the server

**English** · [Português (Brasil)](S-0042-agent-enrollment.pt-BR.md)

- Status: **proposed** 2026-11-30 (the maintainer asked that legacy-server packages come from the console, tied to it, once the protection host is up); awaiting the maintainer's acceptance
- Context: sensor public keys were registered in the collector by hand, a known gap; the console had no way to bring a new server in.
- Decision: [agent-enrollment.md](../agent-enrollment.md), `BK-AE01..AE08`. A console admin creates a single-use code; `possessio-sensor enroll` generates the keys on the server and asks the collector; an admin approves with the key fingerprint; the collector registers the key and, optionally, signs a 30-day client certificate with a minimal CA. Console and collector share one directory; the console never registers keys nor holds them.
- Rejected alternatives: the console receiving requests (it is on loopback, servers do not reach it); unattended enrollment by code alone (a leaked code would be enough); pre-shared keys in packages (one leak serves every server).
- Consequences: with enrollment on, the collector verifies client certificates if given and requires them per path. Threats ST-383 to ST-389.
- Residual risk: a taken-over console can approve a fake data source; the minimal CA key on the collector host. Pending: issuing through possessio-pki/step-ca; renewal.
