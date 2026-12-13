# S-0053 · Protected base required on the edge and gate machine; Shirudo as the full base

**English** · [Português (Brasil)](S-0053-protected-base.pt-BR.md)

- Status: **proposed**
- Context: the edge (Envoy), the WAF and the gate face the network before any authentication. A still-unknown network
  attack on that stack (a flaw in Envoy's HTTP/2 handling that turns into code execution, an "http2shell") goes
  through every layer of the suite, because they run inside the attacked process. S-0011 left runtime shielding
  optional and Shirudo as a future integration, with unverified documentation. The Shirudo project's documentation
  has now been read: open source (BSD-2), from OpenAI with Cisco, no agent, signed BPF "upatches" (ML-DSA-87) loaded
  over a chain sealed at boot; it needs a kernel with the signed BPF loader ABI and its own patches, TPM 2.0 and a
  UKI under Secure Boot; the project itself says it is not yet for production, and no distribution kernel qualifies
  today. An upatch targets a known vulnerable path; against an unknown attack what works is containing what comes
  after: stopping the exploited process from executing another program or opening an outbound connection.
- Decision:
  1. The protection machine only receives Possessio on a **protected base**. `install.sh` refuses without one and
     has no option to skip it; `start.sh` refuses a prepared host with no registered base (BK-PB01, BK-PB08).
  2. **Full base** = Shirudo with `shirudo status --check` confirming the chain and the suite's two upatches loaded:
     `possessio-edge-exec` (Envoy, the gate and the WAF execute no program) and `possessio-edge-egress` (they only
     connect to loopback, the Docker networks and the host's destinations). The operator builds and signs them with
     their own key (BK-PB02..PB04).
  3. While Shirudo does not run on distribution kernels, **provisional base** = Tetragon with the suite's policies for
     the edge's exec and outbound connections, starting in monitor and moving to enforce (Sigkill). The host is marked
     provisional in `host.env`, in `check` and in the wizard summary (BK-PB06, BK-PB07).
  4. The two bases exclude each other: on a Shirudo host Tetragon cannot load policies and the installer refuses
     `--tetragon` (BK-PB05).
  5. The legacy server does not change: its sensor stays without eBPF (inotify and auditd), as in S-0026. When the
     operator protects a legacy web server with Shirudo, the suite ships two upatches for it (the web server and its
     descendants execute only listed programs and connect only to listed networks), and the sensor reports, from
     files only, whether the host is ready for Shirudo and which supported release to upgrade to (BK-PB09..PB11).
- Rejected alternatives: requiring Shirudo now with no exception (it would block every installation today:
  development kernel, TPM and signed boot required, and the project calls itself pre-release); keeping it optional as
  in S-0011 (does not meet the goal of having the base on every installation); relying only on the WAF and L7 limits
  (they run on the same path as the attack and cannot see a parser exploit).
- Amends S-0011: item 7 (optional runtime shielding) and the rejected alternative "mandatory Shirudo" now apply as
  described here for the protection machine; the rest of S-0011 stands.
- Consequences: the installer requires Tetragon or Shirudo on every protection machine; managed platforms without an
  eBPF agent no longer serve as the edge machine; the backend's and the KMS proxy's outbound destinations become
  required configuration for enforce (`--egress-allow`); volume and HTTP/2 exhaustion attacks stay with S-0029,
  because the base contains post-exploitation, not denial of service.
