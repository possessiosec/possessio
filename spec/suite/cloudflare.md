# Cloudflare integration: a staged plan in the console

**English** · [Português (Brasil)](cloudflare.pt-BR.md)

> Plan 0.1.0, for the maintainer to approve. Decision: [S-0052](adr/S-0052-edge-ban.md) (proposed). Stages 1 and 2 are implemented in [edge-ban.md](edge-ban.md); the others are a plan and get their own rules, threats and tests when they are built.

## 1. What it is

A console area, **Integrations › Cloudflare**, with six stages the operator turns on one at a time. Each stage says what it does, the token permission it needs, the Cloudflare plan it requires, what the console prepares, the command the admin runs on the server and how it is proven to work.

The console's rules hold for every stage (the console checks and generates, the admin applies):

- The console never stores or sees a Cloudflare token, never calls the Cloudflare API and never writes to the edge.
- It prepares a settings file (`/etc/possessio/cloudflare.env`, known keys only, nothing executed) and shows the command `sudo …/cloudflare.sh apply <stage>`. The server script shows the difference, asks for confirmation, keeps the previous state and can undo (`cloudflare.sh undo <stage>`).
- One token per stage, with the smallest scope possible, each in a root 0600 file in `/etc/possessio/secrets/`. A stolen token of one stage cannot touch the others.
- The state of each stage (on, off, failing, last check) is written by the server in a status file the console reads read-only. The console shows what is true at Cloudflare without holding a credential.
- Everything the integration creates at Cloudflare carries the mark `possessio:` in its description or note, and it only deletes what carries that mark.
- No DNS change. Proxy on or off for a name is the admin's decision in the Cloudflare dashboard. The one exception is the decoy subdomain record, with its own token and the `possessio:trap` mark ([edge-trap.md](edge-trap.md), S-0066).

## 2. The stages

| Stage | What it solves | Token permission | On the Pro plan | State |
| --- | --- | --- | --- | --- |
| 1. Real client address and closed origin | The edge and nginx see the attacker's address and accept only Cloudflare | none | yes | done (official list updated daily; proof in stage 3) |
| 2. Synchronized ban | Who the WAF refuses repeatedly is banned at Cloudflare and unbanned with fail2ban | Zone · Firewall Services · Read and Edit; plus Zone · Zone WAF · Read and Edit when the ban is limited to host names (edge-ban BK-BAN33) | yes | done |
| 3. Proof that it is Cloudflare (Authenticated Origin Pulls) | Closes the origin to other Cloudflare customers too | Zone · SSL and Certificates · Edit | yes | done |
| 4. Rules at Cloudflare's edge | Virtual patches, rate limits and the ban list applied before the origin | Zone · WAF · Edit, Account · Account Filter Lists · Edit | yes, with limits (below) | plan |
| 5. Cloudflare events in telemetry | What Cloudflare blocked joins the device timeline | Zone · Analytics · Read | yes, through the GraphQL API (Logpush is Enterprise) | plan |
| 6. Device certificate through Cloudflare (mTLS) | Device mTLS routes work with the proxy on | Zone · SSL and Certificates · Edit, Zone · Transform Rules · Edit | **no**: own CA is Enterprise only; on Pro, a name without proxy | plan |

**Pro plan first** (maintainer's request): stages 1 to 5 work on Pro and come first. Only stage 6 needs Enterprise; on Pro it becomes the advice of a name without proxy for mTLS routes. What only exists on higher plans is marked in each stage and the console offers only what the zone's plan has (the server reads the zone's plan in `status`).

### Stage 1. Real client address and closed origin (done)

Cloudflare is optional and stands in front of the edge for CDN, DDoS and a first WAF. The console screen **Protection in front (CDN)** (`BK-CO30`) turns it on: it is generic over providers (none, Cloudflare, other proxies), Cloudflare first, and one choice sets the edge, the header believed for the client address, the never-ban list and nginx's realip ([edge-ban.md](edge-ban.md) `BK-BAN23..BAN27`).


- Done: `POSSESSIO_EDGE_CLIENT_IP=cloudflare` makes the edge accept connections only from Cloudflare's ranges and read the client from X-Forwarded-For with one trusted hop; ban.sh renders nginx's `realip.conf` (`CF-Connecting-IP` only from Cloudflare's ranges).
- Done: the official list (`ips-v4`, `ips-v6`) is kept up to date on the server every day by `provider.sh`, checked before use (HTTPS only, no private or wide range, big shrinks held back) and, when it changes, the edge, fail2ban and nginx are regenerated. The console shows the list's state and warns when it is old.
- Cloudflare's ranges are shared by all its customers. Anyone with an account can point a name of theirs at the origin's address and pass the list. Stage 3 closes that.
- Console: a warning when the edge is in `cloudflare` and stage 3 is off.

### Stage 2. Synchronized ban (done)

[edge-ban.md](edge-ban.md). The "Attacker blocking" screen becomes this stage of the Cloudflare area.

### Stage 3. Proof that it is Cloudflare (done)

Implemented in [edge-ban.md](edge-ban.md) (rules BK-BAN17 to BK-BAN22): `cloudflare.sh origin-proof apply`, `POSSESSIO_EDGE_ORIGIN_PROOF=log|require` in apps.env and the choice on the Attacker blocking screen. The design below is what was built, with one difference: no key stays on the server (each certificate comes with a new CA, and the edge trusts the CA, not the leaf).

- What it does: turns on per-hostname Authenticated Origin Pulls. The server creates a key pair and a client certificate for Cloudflare to use towards the origin, uploads them to Cloudflare (`/zones/{zone}/origin_tls_client_auth/hostnames/certificates`) and enables each name. The Possessio edge then requires that certificate on connections from Cloudflare (the same `filter_chain_match` of stage 1, now validating Cloudflare's client certificate). nginx gets `ssl_verify_client on` with the same CA.
- Why per hostname and with our own certificate: Cloudflare's global certificate is the same for all its customers and proves nothing.
- Safe order: first the edge accepts with and without the certificate (logging only) and the console shows how many connections came without it; then the admin turns the requirement on.
- Proof: a connection from a Cloudflare range without the certificate is refused before HTTP.
- Risk: the private key goes to Cloudflare (it needs it). Yearly rotation by the script, with two active certificates during the change.

### Stage 4. Rules at Cloudflare's edge

- Virtual patches: the candidates the guard and the deception vault already export become Cloudflare custom rules. On Pro: up to 20 rules, no regular expressions and no log-only action (`log` is Enterprise only). So each new rule starts as `managed_challenge` for up to 72 hours and only then becomes `block`; a rule that needs a regex stays in the local WAF.
- Rate limits: Pro has 2 rules, counted per IP, a period of up to 1 minute, a block of up to 1 hour, filtering on host and path. The console picks the two most sensitive L7 DoS routes (sign-in and token issuance by default), with headroom over the local limits (Cloudflare cuts the bulk, the edge cuts the rest). Business raises this to 5 rules and 10 minutes.
- Ban list: Pro has 10 IP lists and 10,000 items per account. When stage 2 bans pass a few hundred, they can go to a list `possessio_bans` with a single rule instead of one rule per address.
- Cloudflare managed rules (Pro and up): the console only shows whether they are on, because turning them on is the admin's decision in the dashboard.
- All in one ruleset named `possessio`, versioned; `apply` replaces the whole set, `undo` restores the previous version.
- Proof: each generated rule has a test request it blocks and a legitimate request it lets through.

### Stage 5. Cloudflare events in telemetry

- Every few minutes the server reads the zone's security events through the GraphQL Analytics API (read only) and writes them, pseudonymized like the rest, in the format telemetry already reads. On Pro the API keeps up to 31 days of events and queries of up to 30 days; polling every few minutes stays well inside that. On Enterprise, Logpush to a collector endpoint replaces the polling.
- What goes in: Cloudflare's action, rule, route, country and ASN, pseudonymized address. No body.
- Use: device history shows "blocked at Cloudflare". Cloudflare's bot score exists only with Bot Management (Enterprise); when present it feeds the risk score (header accepted only on a connection proven by stage 3).
- Proof: a test block shows in the history screen with the same time and the same pseudonymized address.

### Stage 6. Device certificate through Cloudflare

Today, with the proxy on, Cloudflare terminates TLS and the device certificate never reaches the edge: mTLS routes only work on a name without proxy. Two paths:

- **Enterprise (own CA, up to 5 per account):** the server uploads the devices' intermediate CA (`mtls_certificates`), associates the names (`certificate_authorities/hostname_associations`) and creates two transform rules, in this order: always remove client-sent `Client-Cert` and `Client-Cert-Chain`; then, if `cf.tls_client_auth.cert_verified and not cf.tls_client_auth.cert_revoked`, set `Client-Cert` (RFC 9440) to the certificate. The edge accepts `Client-Cert` only on a connection already proven by stage 3; the gate checks the chain again with its own CA and binds the token to the certificate as it already does.
- **Pro and Business:** the console recommends a separate name only for mTLS routes, without proxy (grey cloud), and warns that this name has neither Cloudflare's WAF nor its ban (stage 2 still applies locally).
- Requires: stage 3 on and the Enterprise plan. Without it any Cloudflare customer could send a forged `Client-Cert`.
- Proof: a device with a good certificate passes; a certificate from another CA, a revoked one or a client-sent `Client-Cert` header are refused.

## 3. Recommended order

1 and 2 (done) → 3 (closes the most serious gap and is required by 6) → 5 (read only, no risk) → 4 (changes rules that apply to every name of the zone) → 6 (Enterprise only; on Pro, a name without proxy for mTLS routes).

## 4. Out of this plan

- Cloudflare Tunnel (origin with no open port): good, but it changes the edge's design; an alternative to stage 3 if the maintainer wants it.
- Cloudflare Access (Zero Trust) and Turnstile: the anti-bot challenge and device possession are already Possessio's.
- Changing DNS or a name's proxy mode.

## 5. Threats to handle when the stages are built

- Headers Cloudflare writes (`Client-Cert`, bot score, address) forged by someone arriving another way: accepted only on a connection proven by stage 3.
- One stage's token used to turn another off: one token per stage, minimal scope.
- A stage 4 rule that blocks the whole zone by mistake: `managed_challenge` first (no log-only action below Enterprise), versioned ruleset, `undo`.
- Stage 3 key leaked through Cloudflare: yearly rotation, revocation in the script.

Stage 3: ST-613 to ST-617 in [edge-ban.md §5](edge-ban.md#5-threats). Stage 1 list: ST-618 and ST-619 in the same section.
