# Remote support

> Português: [pt-BR/remote-support.md](pt-BR/remote-support.md)

Remote support lets the Possessio support team open an SSH session on the protected server for a limited time, through an HTTPS address, without opening a port and without a VPN or a Cloudflare account. The administrator decides who gets in, at which level and for how long, watches every command live, and can end it at any moment. Rules: [console.md §4d](../spec/suite/console.md#4d-remote-support); decision: [S-0069](../spec/suite/adr/S-0069-remote-support.md); wire protocol: [remote-support-protocol.md](../spec/suite/remote-support-protocol.md).

## For the administrator

### Install the bridge (download once)

The console hands the bridge to the server once, through a single-use link:

In the default installation the console is ready: the signed package comes inside the release and step 1 is done. The bridge is never installed by itself, because it runs as root: until you do steps 2 and 3 there is no way in. The server also needs `cloudflared` (Cloudflare's official package) for the tunnel; the installer warns when it is missing. To remove the screen and stop a bridge already installed, add `POSSESSIO_REMOTE_SUPPORT=off` to `/etc/possessio/host.env` and run `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. An automatic update of the suite also updates a bridge already installed, after checking its signature; it never installs or turns one on, and an open session ends when the bridge restarts.

1. Only outside the default installation: put the release's signed files in a folder the console reads (`-remote-support-pkg-dir`): `possessio-remote-support-<version>.tar.gz`, `possessio-remote-support-install.sh` and their `.sigstore.json`. Give the console a state folder (`-remote-support-state`):

   ```bash
   possessio-console ... -remote-support-socket /run/possessio/remote-support.sock -remote-support-dir /var/lib/possessio-support \
     -remote-support-state /var/lib/possessio-console/remote-support -remote-support-pkg-dir /opt/possessio/remote-support
   ```

2. In **Audit and integration → Remote support**, under "Bridge package (download once)", pick how long the link lives (5, 15 or 60 minutes) and press **Make a single-use download link**. The console asks for your passkey if your sign-in is older than 10 minutes.
3. Run the command shown on the server. It downloads the package once, and the installer checks the cosign signature of the release before it installs anything (`--identity`/`--issuer` of the release; on a server installed with a pinned key the command carries neither and the installer uses that key). It installs the bridge, writes this server's installation token in `/etc/possessio-support/install.json` (0600) and starts the `possessio-support-bridge` service.

The link works once and the screen shows who made it and who downloaded it, from which IP and when. **Revoke installation** makes the bridge refuse every session from then on; a new download is a new installation.

Bridge options (in the service unit):

- `-tunnel quick` (default) starts `cloudflared` only while a session lasts and uses its `trycloudflare.com` address; it needs `cloudflared` on the server and outbound HTTPS, no account.
- `-tunnel edge -edge-base https://support.example.com -listen 127.0.0.1:7443` uses a route on your own Possessio edge to a fixed local port instead.
- On a server with SELinux in enforcing mode the container policy may refuse the console's access to the bridge's socket (not tested yet); the screen then says the bridge does not answer.
- `-ctl` names the command allowed in the "adjust" level (default `/usr/local/sbin/possessioctl`); `-log-groups` the groups whose logs the account may read.
- `-remote-support-dir` (console) adds the session history and recordings to the support package.

When the bridge starts it removes any support account left by a crash, before anything else. Without `install.json` it does not start.

### Turn it on

1. Support sends you one line that starts with `ssh-ed25519`. It is a public key, new for this case.
2. In the console, open **Audit and integration → Remote support** (admin role).
3. Paste the line in "Paste the key support sent", write the ticket number and how long the access code is valid (15 minutes by default), the reason, pick the duration (30 min, 1 h, 4 h or 8 h) and the level, and tick that log excerpts may pass through an AI.
4. Press **Turn on remote support**. Copy the access command shown and send it to support. It carries the address, the session name and the server's host key fingerprint. It is the access code of this ticket: if support does not sign in within the time chosen, it expires; turn it on again for a new one, with no new download. The console asks for your passkey if your sign-in is older than 10 minutes.

### Levels

| Level | What support can do |
|---|---|
| Full (default) | root through `sudo` while the session lasts |
| Adjust | `sudo possessioctl` directly; any other `sudo` becomes a request you answer |
| Read only | read logs through the log groups; any `sudo` becomes a request you answer |

You can change the level during the session, and extend it 30 minutes at a time up to 8 hours from the start.

### Requests and temporary elevation

In "adjust" and "read only", a `sudo` the level does not allow, or `possessio-elevate "<reason>"`, shows up as a request with the exact command and the reason. You choose:

- **Approve this command only**: it runs once as root, recorded.
- **Full sudo for 15 min**, **30 min** or **until the session ends**.
- **Refuse**.

A request with no answer in 5 minutes is refused. An elevation never passes the end of the session. **Revoke elevation** puts the level back at once and stops the root commands still running.

### Ending

The session ends when you press **End now**, when the time runs out, when the console stops answering for 30 seconds, when the tunnel dies or when the bridge stops. Connections close within 2 seconds, the account's processes are killed, the account, its home and its sudo rule are deleted, the tunnel stops and the recording is signed.

### Afterwards

Each session leaves a recording (asciicast) and a line in `history.jsonl`, and every step is in the console's audit trail. To check that a recording was not changed:

```bash
possessio-support-bridge verify -key /var/lib/possessio-support/recording-signing.key.pub /var/lib/possessio-support/recordings/<file>.cast
```

Run it as root: the public key is 0600, like the signing key. The bridge also runs only programs it can check (`cloudflared`, `useradd`, `visudo` and the shell): an absolute path, or a name in `/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin` (the environment's `PATH` does not count), owned by root and writable by no one else, in a directory no one else can write.

## For the support team

- Draw a new ed25519 key for each case and send only the public line, with the comment `possessio-<session>` if you want to name the session.
- Connect with any SSH client that can carry SSH inside a binary WebSocket to the address you received, user `possessio-support`, with that key.
- Check the server's host key against the fingerprint in the access command before you send anything; stop if it differs.
- To ask for more rights, run `possessio-elevate "<reason>" [command]` as its own command (a second connection works while a shell is open) and wait for the administrator.
- Delete the private key when the case is closed.
