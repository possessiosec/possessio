# Outbound firewall rules for the protection server

Open these destinations in the customer's firewall **before** running the installer. `install.sh check` (and step 1 of
the wizard) tests each HTTPS destination below and stops with the host name and what it is for when one does not
answer. Every rule is outbound only, from the protection server. Nothing here needs an inbound rule; inbound rules are
at the end of the page.

All HTTPS traffic goes to TCP 443. Allow by **host name** (DNS-based rules or an HTTP proxy that allows these names):
most of these services sit behind CDNs and their IP addresses change without notice.

## Always required

| Destination | Port | Used for |
|---|---|---|
| The DNS resolvers of the server | UDP/TCP 53 | Name resolution for everything below |
| NTP servers of the distribution (or your own) | UDP 123 | Clock sync (chrony or systemd-timesyncd). Signatures and certificates fail with a wrong clock |
| Operating system repositories (Ubuntu, Debian, RHEL, Rocky, AlmaLinux, Oracle Linux mirrors) | TCP 443 (and 80 where the mirror is HTTP with signed metadata) | OS updates, the hardening packages (auditd, chrony, ufw/firewalld) and **fail2ban** |

## Installation

| Destination | Port | Used for |
|---|---|---|
| `github.com` | TCP 443 | Possessio release files, cosign binary, **Tetragon release package** (protected base) |
| `release-assets.githubusercontent.com`, `objects.githubusercontent.com` | TCP 443 | Downloads that `github.com` redirects to (release assets) |
| `ghcr.io`, `pkg-containers.githubusercontent.com` | TCP 443 | Possessio container images (gate, WAF, console, collector, telemetry, relay) |
| `cgr.dev` | TCP 443 | Redis and PostgreSQL images |
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` | TCP 443 | Envoy image |
| `tuf-repo-cdn.sigstore.dev` | TCP 443 | Sigstore trust root, to verify image and release signatures |
| `rekor.sigstore.dev` | TCP 443 | Sigstore transparency log, checked when signatures are verified |
| `download.docker.com` | TCP 443 | Docker Engine and the Compose plugin, **only when Docker is not installed yet** |
| `quay.io` | TCP 443 | Keycloak image, **only with the optional `--idp keycloak`** |

Distribution-specific extras:

| Distribution | Destination | Used for |
|---|---|---|
| Rocky Linux, AlmaLinux, CentOS Stream | `mirrors.fedoraproject.org` and the EPEL mirror it picks | fail2ban comes from EPEL (enabled through the distribution's signed `epel-release` package) |
| Oracle Linux | `yum.oracle.com` | fail2ban from Oracle's EPEL (`oracle-epel-release-el<version>`) |
| RHEL | `cdn.redhat.com`, `mirrors.fedoraproject.org` | fail2ban from EPEL; on RHEL you enable EPEL yourself (the installer says how) |

## Automatic updates (`--auto-update`)

The update timer runs every 6 hours. It needs:

| Destination | Port | Used for |
|---|---|---|
| `github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com` | TCP 443 | Finds the latest release and downloads the signed bundle |
| `tuf-repo-cdn.sigstore.dev`, `rekor.sigstore.dev` | TCP 443 | Verifies the release signature before anything changes |
| `ghcr.io`, `pkg-containers.githubusercontent.com` | TCP 443 | New Possessio images |
| `cgr.dev`, `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` | TCP 443 | Only when a new version changes the Redis, PostgreSQL or Envoy image |

OS security updates (unattended-upgrades or dnf-automatic) keep using the OS repositories above.

## Optional integrations

| Destination | Port | Used for |
|---|---|---|
| `api.cloudflare.com` | TCP 443 | fail2ban bans also applied at Cloudflare (`ban.sh`), only when you turn it on in the console |
| `www.cloudflare.com` | TCP 443 | Daily refresh of Cloudflare's address ranges, only with Cloudflare in front (`provider.sh`) |
| Your KMS or HSM endpoint (AWS, Google Cloud, OCI, Azure) | TCP 443 | Gate assertion key, when you choose a cloud KMS |
| Your SIEM | the port you configure | Telemetry export, only after you add a destination in the console ([how to](telemetry.md)) |
| `*.trycloudflare.com`, Cloudflare Tunnel edge | TCP 443, UDP/TCP 7844 | Remote support, only while an administrator keeps a session open ([how to](remote-support.md)) |
| Your application servers | the ports in `apps.env` | The protected applications behind the edge |

`fulcio.sigstore.dev` is only needed to sign, not to verify, so the protection server does not need it.

## Inbound, for reference

| Port | From | Used for |
|---|---|---|
| TCP 8443 | The CDN or load balancer only | The edge (Envoy) |
| TCP 9443 | The legacy servers running the sensor | Sensor connections to the collector |
| TCP 22 (or your SSH port) | The admin network only | Administration |

The installer turns on the host firewall with only these ports open. Restrict them further in the cloud firewall.

## Isolated networks

If you use your own mirrors, set `POSSESSIO_NETWORK_CHECK=no` so the check does not test the public hosts, and point
the installer at your mirrors (`POSSESSIO_DOCKER_REPO`, `POSSESSIO_TETRAGON_URL`, a package mirror for fail2ban).
Fully offline installation is not supported yet.
