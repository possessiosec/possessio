# S-0051 · Learning mode of the sensor: AppArmor in complain and auditd in the tracer, the console builds the profile and the administrator applies it

**English** · [Português (Brasil)](S-0051-sensor-learn-mode.pt-BR.md)

- Status: **accepted** (it records the maintainer's decision that the console checks and generates the command and never writes to the server, and the administrator applies enforce on the server; the other choices are the specification's and can be revisited) · implements the L2 and L3 levels of S-0031 and changes its point 3 · specification [sensor-learn.md](../sensor-learn.md)
- Context: the maintainer asked for an optional mode of the legacy-server sensor, with root like the fence, that puts the web application's process under an AppArmor profile in complain mode, uses auditd for programs started, outbound connections and writes outside the expected places, sends the events to the console to build a positive profile over a window that covers the rare routines, and then lets the administrator apply it in enforce on the server. A shell started by the application runtime must be a strong alert already during learning. On RHEL and CentOS an SELinux equivalent must at least be specified. The maintainer decided that the console checks and generates the command, and **never writes to the server**.
- Decision:
  1. The mode lives in `possessio-tracer`, optional, Linux only. `learn-start`, `learn-stop`, `enforce` and `rollback` run as root on the terminal; the `run` service only reads logs, with `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`.
  2. The tracer has its own key and chain of envelopes, spool and mTLS to the collector, like `possessio-heal`, instead of handing observations to the sensor over a local socket as S-0031 drew it. The sensor stays as it is.
  3. **Departure from S-0031 point 3**: the console does not sign, push or serve commands to the tracer. It checks readiness, builds a deterministic profile, serves the file only for the hash the administrator saw and prints the command; the administrator applies it with the tracer, which checks the hash and the profile's structure, asks for the subject's name and keeps a rollback copy.
  4. Readiness: 35 days in complain, 14 quiet days, no interruption, every scheduled job of the account seen running, and a person's decision with a reason on every flagged item and strong alert. An early command needs an administrator and a reason, and is recorded.
  5. Attachment by unit for shared runtimes (several JVM services on one `java` binary); the enforce profile keeps the learning attachment.
  6. SELinux on RHEL and CentOS: specified (a new permissive domain only for an unconfined subject, printed and never loaded by the tracer; `auditallow` for a confined subject; never global permissive), not built; the first release learns there with auditd only.
- Alternatives rejected:
  - The console pulls or pushes signed orders to the tracer (S-0031 point 3): the maintainer chose that the console never writes to the server.
  - Learning in the sensor itself: it would need root and break S-0016.
  - Attachment by path only: confines every service of a shared runtime.
  - Global permissive SELinux, or making a confined domain permissive, to learn: weakens what is in force.
- Consequences: one more optional privileged binary on the customer's server (threats ST-580 to ST-599); no seccomp or egress enforcement from this mode; enforcement depends on a person running a command on the server. Numbers: BK-AP01..AP40, NT-126..NT-145, ST-580..ST-599.
