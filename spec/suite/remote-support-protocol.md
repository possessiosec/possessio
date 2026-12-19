# Remote support: wire protocol

**English** · [Português (Brasil)](remote-support-protocol.pt-BR.md)

Decision: [S-0069](adr/S-0069-remote-support.md). Rules: [console.md §4d](console.md#4d-remote-support). Server side: `go/rsupport`, `possessio-support-bridge`.

This page describes what a client must do to reach a remote support session. Any SSH client with a WebSocket transport works; no specific tool is required.

## 1. What the administrator sends

After an administrator turns remote support on, the console shows an access command with three values:

- the access address, `https://<public host>/s/<secret>`, where `<secret>` is 22 characters of base64url (128 bits);
- the session id `<sid>` (taken from the comment `possessio-<sid>` of the public key that was pasted);
- the host key fingerprint, `SHA256:<base64>`, OpenSSH format.

The account is always `possessio-support`. The only accepted credential is the private half of the `ssh-ed25519` public key the administrator pasted.

The access command is the access code of one ticket: it must be used within the window the administrator chose (5 to 60 minutes, 15 by default). If no client signs in by then, the session ends and the address stops answering; the administrator turns it on again and sends a new command. Once a client has signed in, the session lasts its duration.

## 2. Transport

1. Open a WebSocket (RFC 6455) to the access address with `wss://` (`ws://` only on loopback). No `Origin` or subprotocol is required. Any other path, or a wrong secret, answers `404`.
2. Every WebSocket message is a **binary** frame. The bytes of all frames, in order, are the raw SSH stream (RFC 4253) in each direction: the version line, then the binary packets. Frame boundaries carry no meaning.
3. The server side ends the WebSocket when the session ends.

## 3. SSH

- Server version string: `SSH-2.0-PossessioSupport`.
- Key exchange: `mlkem768x25519-sha256`, `curve25519-sha256` or `curve25519-sha256@libssh.org`. All three send the host key in clear in the server's `SSH_MSG_KEX_ECDH_REPLY` (message 31), as the first `string` (`K_S`), before `SSH_MSG_NEWKEYS`.
- Host key: Ed25519, new for each session. **A client must check that the SHA-256 of `K_S` (base64 without padding) equals the fingerprint the administrator sent, and stop otherwise.** A client that proxies the stream can do it by reading the server's packets until message 31, before forwarding them; plain OpenSSH can do it with a `known_hosts` line built from the full key, or by comparing the fingerprint it prints.
- Authentication: `publickey` only, user `possessio-support`, 3 tries.
- Channels: `session` only, with `pty-req`, `window-change`, `shell` and `exec`. Port forwarding (local and remote), agent and X11 forwarding, `env` and subsystems (`sftp`) are refused.
- Each `exec` runs as `/bin/bash -c <command>` in the account's home. The exit status comes as `exit-status`.
- In the "adjust" level, an `exec` that starts with `sudo` and does not name `possessioctl` waits up to 5 minutes for an administrator to approve it once; meanwhile the client gets a line on stderr. In "read only" the same happens to any `sudo`. `possessio-elevate "<reason>" [command]` asks for a temporary elevation in the same way. While an elevation is on, `sudo` runs directly; when it ends, running commands are closed with no exit status. A refused or expired request exits with status 1. Only the first word of an `exec` is screened: a `sudo` inside a longer shell line meets the system's own sudo rule, which refuses it in "read only". Lines typed in an interactive `shell` are recorded but not screened, so a request is made from an `exec` (a second connection with `possessio-elevate "<reason>"`); once granted, `sudo` works in the open shell too.

## 4. Example with OpenSSH and a generic WebSocket tool

```
ssh -i <private key> -o IdentitiesOnly=yes -o User=possessio-support \
    -o ProxyCommand='websocat --binary wss://<public host>/s/<secret>' \
    -o HostKeyAlias=possessio-<sid> -o StrictHostKeyChecking=ask possessio-<sid>
```

Compare the fingerprint OpenSSH prints on the first connection with the one the administrator sent before typing `yes`.

## 5. What the server records

Every command, every line typed in a shell and all output are written to the session's recording before they run or leave; requests, decisions and refusals too. The administrator sees them live and the recording is signed when the session ends.
