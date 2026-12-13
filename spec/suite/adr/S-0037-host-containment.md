# S-0037 · Host containment: egress closed by default through the fence, and a web root that heals through a separate privileged `possessio-heal`

**English** · [Português (Brasil)](S-0037-host-containment.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-29 (decision card; proposed the same day). The maintainer asked for: egress closed after learning what the application needs; under attack only internal traffic and long-seen destinations; a console page listing restricted machines, rules in force and blocked attempts with counts; and a self-healing web server available only under attack ("freeze now"), with a list of legitimate file hashes, quarantine and restore, limited to the web server's folders.
- Context: once code runs on the legacy host the edge is blind. The sensor (S-0016) already observes files and bypass; the fence (S-0017) already applies inbound firewall rules with signed commands, simulation and rollback.
- Decision: [host-containment.md](../host-containment.md), `BK-N200..N251`. (1) The sensor learns outbound destinations (names for the internet, addresses for internal), clean periods only, first set signed by an operator. (2) The fence gains a separately enabled `egress` capability on the output hook, resolving allowed names itself. (3) A policy table per posture; metadata addresses and foreign resolvers always blocked. (4) The good list is the sensor's baseline plus a good copy in the collector, changed only on a release notice. (5) "Freeze now" only in `paranoia`: difference shown first, then quarantine of what is not listed and restore of what changed, repeated within 10 s, by a new optional root binary `possessio-heal`. (6) Unfreezing needs two signatures.
- Variant 1, internal network under attack:
  - **A (in the spec)**: only learned internal destinations stay open in `paranoia`; an unseen internal destination is blocked with an alarm, because lateral movement happens there.
  - B (the maintainer's first wording): the whole internal range stays open under attack.
- Variant 2, when the good list is taken:
  - **A (in the spec)**: kept before the attack, changed only with a release notice.
  - B (the maintainer's first wording): registered when freezing. A file planted before the freeze would enter as legitimate.
- Variant 3, who heals:
  - **A (in the spec)**: a separate binary `possessio-heal`, so the fence keeps its rule of never reading application files (BK-N110).
  - B: a capability of the privileged applier of the hardening profile (S-0031). Fewer binaries, wider privilege in one process.
  - C: inside the fence. Refused: breaks BK-N110 and its fixed scope.
- The maintainer has not ruled on these three variants; A is applied and each is reversible.
- Rejected alternatives: the sensor enforcing (it is unprivileged and accepts no command by design); address-based rules for internet destinations (mail and cloud services move); emptying quarantine automatically (it is evidence); freezing runtime folders (uploads, sessions, cache).
- Consequences: rules `BK-N200..N251`; threats ST-330..ST-339; a second root component on the legacy host for those who enable healing; the collector stores a copy of the web root (source code and possibly secrets) and must protect it; the fence's fixed scope (BK-N114) is extended by a separate table, not changed; new console page per host.
- Residual risk: an attacker with root stops both components (silence is the signal); exfiltration through an allowed destination (ST-332); `possessio-heal` is a root process that writes files (ST-336, rated high).
