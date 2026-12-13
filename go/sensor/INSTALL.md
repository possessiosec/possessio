# Installing the Possessio sensor on a legacy server

The sensor is the only Possessio component that runs on the legacy server you protect. It is a static binary with
no dependencies. It runs as an unprivileged user at the lowest CPU and I/O priority, and it reports to the
collector on the protection host over outbound mTLS. The fence (firewall helper), the healer and the tracer are
optional and privileged.

## Install and connect to your console in one line

On the protection host's console, open **Enroll legacy servers**, press **New enrollment code** and type the
server's name. The console shows a line like this one, with your collector's address, its key pin and a code that
works once for 30 minutes:

```sh
curl -fsSL https://github.com/possessiosec/possessio/releases/latest/download/possessio-sensor-install.sh \
  | sudo sh -s -- --collector https://10.0.0.5:9443 --pin 5861de6b...c8df3 --code Q7NW-OWQY-5Q35-F5VF-UVUH-JE4KRI --id web-01 --start
```

Paste it on the legacy server as root. It installs the sensor as described below, creates the server's keys (they
never leave it), asks the collector to enroll and prints a key fingerprint. Check that the console shows the same
fingerprint and approve it. The server then receives its client certificate, writes
`/etc/possessio-sensor/sensor.json` (web root and access logs found on the server, or the ones you give with
`--root` and `--log`) and starts the sensor. The certificate is valid for 30 days and the sensor renews it by itself
before it expires.

The collector listens on port 9443 of the protection host: open it for the legacy servers. If the console says that
enrollment is not connected, run `sudo deploy/container/enroll.sh setup` on the protection host and restart the
stack (`systemctl restart possessio-stack`).

## One command

```sh
curl -fsSL https://github.com/possessiosec/possessio/releases/latest/download/possessio-sensor-install.sh | sudo sh
```

On hosts with only `wget`:

```sh
wget -qO- https://github.com/possessiosec/possessio/releases/latest/download/possessio-sensor-install.sh | sudo sh
```

To install the fence too, copy your configuration and start the service in the same step:

```sh
curl -fsSL https://github.com/possessiosec/possessio/releases/latest/download/possessio-sensor-install.sh \
  | sudo sh -s -- --with-fence --config /root/sensor.json --start
```

The installer needs only `sh`, `curl` or `wget`, `sha256sum` (coreutils or BusyBox), `openssl` (to check the
signature) and the system package tool. It does not use Python, Perl or cosign. It then:

1. Detects the CPU (`amd64`, `386`, `arm64`, `armv7`) and the kernel tier. Kernels from 3.2 get the `modern`
   build. Kernel 2.6.32 gets the `legacy-linux` build, which exists for `amd64` and `386` only.
2. Picks the package format: `deb` on Debian and Ubuntu, `rpm` on RHEL, CentOS, Rocky, Alma, Oracle, Amazon
   Linux, Fedora and openSUSE, `apk` on Alpine, and a `tar.gz` everywhere else (BusyBox, unknown systems). EL6 gets
   the `el6` rpm.
3. Downloads `possessio-sensor-SHA256SUMS` and its signature `possessio-sensor-SHA256SUMS.sig`, and checks the
   signature with `openssl` against the Possessio release key pinned in the installer (ECDSA P-256). Then it
   downloads the packages and checks each one against that signed list and against the SHA-256 written into the
   installer. If anything fails or disagrees, nothing is installed.
4. Installs them with `dpkg`, `rpm`, `apk` or `tar`. The post-install step creates the `possessio-sensor` user
   and the state directory. It starts nothing unless you pass `--start`.

| Option | What it does |
|---|---|
| `--with-fence` | also install `possessio-fence` |
| `--component NAME` | `sensor` (default), `fence`, `tracer` or `heal`; repeatable (no `legacy-linux` tracer) |
| `--config FILE` | copy FILE to `/etc/possessio-sensor/sensor.json` (mode 0640, group `possessio-sensor`) |
| `--start` | enable and start the sensor with systemd, OpenRC or SysV init |
| `--from DIR` | install from packages already in DIR (isolated networks); hashes are still checked |
| `--base-url URL` | download from a mirror of the release assets (HTTPS only) |
| `--hash-only` | host without `openssl`: skip the signature and keep only the embedded hashes (see below) |
| `--pubkey FILE` | trust FILE instead of the pinned key (only for packages you built and signed yourself) |
| `--collector URL` | enroll with the collector at URL (`https://host:9443`); needs `--pin`, `--code` and `--id` |
| `--pin HEX` | SHA-256 of the collector's public key, as the console shows it |
| `--code CODE` | single-use enrollment code from the console (30 minutes) |
| `--id ID` | the server's name in the console (letters, digits, `.`, `_`, `-`) |
| `--root DIR` | web root to watch; repeatable (default: `/var/www/html`, `/var/www` or the nginx default, if present) |
| `--log FILE` | access log to read; repeatable (default: the usual nginx, Apache and httpd logs that exist) |
| `--wait DURATION` | how long to wait for your approval in the console (default `15m`) |
| `--dry-run` | download and verify, print the install commands, change nothing |

## The release key

Every release signs the package list with one key. Its public half is pinned in the installer, committed in the
repository at [`go/sensor/keys/release-signing.pub.pem`](keys/), and published at https://possessiosec.com/keys/.
The installer prints its fingerprint on every run. Compare that fingerprint with the website. A tampered release
asset, mirror or CDN cannot produce a valid signature. The private key exists only as a secret of the repository's
`release` environment, and the maintainer approves each release that uses it.

What the key does not cover: if the installer you run was itself replaced, it can carry another key. Check the
fingerprint it prints, or verify the installer before running it (next section).

Hosts without `openssl` (minimal containers, some Alpine and BusyBox systems) stop with a message. You have
three options. Install `openssl` from the distribution. Or verify on another machine and install with `--from`
(below). Or accept `--hash-only`, which checks only the hashes written into the installer.

## Verify the installer first (recommended)

Piping a script into a shell trusts GitHub's TLS for the script itself. To check the script before it runs:

```sh
base=https://github.com/possessiosec/possessio/releases/latest/download
curl -fsSLO $base/possessio-sensor-install.sh
curl -fsSLO $base/possessio-sensor-install.sh.sigstore.json
cosign verify-blob --bundle possessio-sensor-install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/possessiosec/possessio/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com possessio-sensor-install.sh
sudo sh possessio-sensor-install.sh
```

You can run `cosign` on any workstation and copy the verified script to the server. `possessio-sensor-SHA256SUMS`
also has a cosign bundle (`.sigstore.json`) for manual installs:
`openssl dgst -sha256 -verify release-signing.pub.pem -signature possessio-sensor-SHA256SUMS.sig possessio-sensor-SHA256SUMS`.

## Servers without internet access

Download the installer, `possessio-sensor-SHA256SUMS`, `possessio-sensor-SHA256SUMS.sig` and the packages for the
server on a machine that has access. Verify the installer as shown above, copy everything to the server and run:

```sh
sudo sh possessio-sensor-install.sh --from /path/to/packages --with-fence
```

Very old systems (CentOS 6, Ubuntu 12.04) may not reach GitHub because of their TLS libraries. Use `--from` there.

## Configure and check

The installer leaves a template at `/etc/possessio-sensor/sensor.json.example`. Fill in `sensor_id`, the collector
URL and its key pin (from the protection host), the client certificate and key, the roots to watch and the logs to
read. Then run one cycle in the foreground:

```sh
sudo -u possessio-sensor possessio-sensor run --config /etc/possessio-sensor/sensor.json --once
```

Start the service when the cycle is accepted: `systemctl enable --now possessio-sensor`, or
`rc-service possessio-sensor start`, or `/etc/init.d/possessio-sensor start`.

## Windows

The release also carries `possessio-sensor-<version>-modern-windows-amd64.exe` and the `legacy-windows` build for
older Windows Server versions. Their hashes are in `possessio-sensor-SHA256SUMS`.

## Removing

`dpkg -r possessio-sensor`, `rpm -e possessio-sensor` or `apk del possessio-sensor`. For the tarball, run
`/usr/share/possessio-sensor/preremove.sh` and delete the files the tarball listed (`tar -tzf`).
