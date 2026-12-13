# Virtual KMS (keys in software) and migration to a cloud KMS or HSM

**English** · [Português (Brasil)](software-kms.pt-BR.md)

Decision: [S-0045](adr/S-0045-software-kms.md). Code: `go/keys` (`softkms.go`, `risk.go`, `gcpkms.go`, `azurekv.go`, `ocikms.go`, `migrate.go`), `go/cmd/possessio-keys`, `go/console/keys.go`, `deploy/container/lib/software-risk.sh`, `deploy/container/software-kms-risk.txt`. Rules `BK-KM01..KM35`, threats ST-470 to ST-482.

Three keys sign for the suite: the gate assertion key, the device CA key (step-ca or the Go PKI) and the control-plane key that signs sync bundles. Production keeps them in a KMS or HSM (BK-H40). The virtual KMS lets a small deployment, a test or a homologation run with the keys in software on the protection server, after someone reads the risk and agrees to it, and gives a way out to a cloud KMS or HSM without downtime.

## 1. Virtual KMS

| Rule | Text |
| --- | --- |
| BK-KM01 | `softkms:` keeps a P-256 key in a file encrypted with AES-256-GCM under a key derived by PBKDF2-SHA-256 (600 000 iterations, 16-byte salt) from a passphrase read from a mounted file (20 characters or more). The key's purpose (`gate-assertion`, `pki-ca`, `sync`), its kid and its creation date are the AEAD's additional data. The file is written atomically (temporary file in the same directory, fsync, link to the final name, fsync of the directory), with mode 0600, never overwritten, and refused when group or others can read it; the key directory must have mode 0700. The envelope and the acceptance are read with `jsonstrict` (duplicate or unknown members refused). |
| BK-KM02 | The software signer signs in the process and never exposes the private key (no `Private()`); `keys.IsSoftware` reports it. A file whose purpose differs from the `purpose=` asked is refused. |
| BK-KM03 | The risk text (`keys.RiskTitle`, `keys.RiskText`) says, in plain words, who can copy the key, that the copy leaves no trace, and that a key that lived in software is rotated, never imported. The installer shows `deploy/container/software-kms-risk.txt`, equal byte for byte to the library text (test). An acceptance holds the SHA-256 of the text: when the text changes, the acceptance stops counting. |
| BK-KM04 | Outside the lab, `softkms:` opens only with `risk=` pointing to an acceptance (`possessio-software-key-risk/1`: who, when in UTC, via `installer`, `console` or `cli`, backend `softkms` or `vault-local`, purposes) that covers the key's purpose and the current text. The acceptance file is refused when group or others can write it; unknown fields are refused. |
| BK-KM05 | The gate logs a warning with the kid at every start while its assertion key is in software outside the lab. |
| BK-KM06 | The installer offers, for the gate key, a cloud KMS or HSM (recommended, a reference to a key already created), the local Vault (a virtual KMS, marked NOT RECOMMENDED IN PRODUCTION) or the company Vault. The local Vault shows the full risk in a large alert and continues only after the person types `DE ACORDO` and says who is accepting; without a terminal it needs `POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO` and `POSSESSIO_RISK_BY`. The acceptance goes to `/etc/possessio/risk/software-risk.json` and to the installation log, and is left out of the reusable answers file: another machine needs another acceptance. The summary shows the key in yellow. |
| BK-KM07 | `possessio-keys retire` takes one purpose out of the acceptance (removing the file when none is left) and overwrites with zeros, then removes, that purpose's key file. On SSDs and copy-on-write file systems overwriting does not guarantee erasure: that is why the key is rotated, never reused. |

## 2. Destinations

| Rule | Text |
| --- | --- |
| BK-KM10 | `go/keys` signs through Google Cloud KMS and Cloud HSM (`gcpkms:`), Azure Key Vault and Managed HSM (`azurekv:`), OCI Vault (`ocikms:`, OCI request signature with the API key) and AWS KMS (`awskms:`, already present). Standard library only, HTTPS only, the key version pinned in the reference; every remote signature is checked against the public key read at start before it is used. |
| BK-KM11 | A key the provider reports as imported is refused (Cloud KMS `importJob`, OCI version origin other than `INTERNAL`); an Azure key marked exportable is refused; with `require-hsm=1` a key outside an HSM is refused. Each signer reports where the key is (`hsm`, `software`, `kms-fips`). |
| BK-KM12 | Cloud credentials come only from mounted files (`token-file=`, `credentials-file=`, `api-key-file=`, the latter refused when group or others can read it) or from the provider's fixed metadata address; never from environment variables or the command line. |

## 3. Migration

| Rule | Text |
| --- | --- |
| BK-KM20 | `keys.MigrationPlan` (shown by the console and by `possessio-keys plan`) builds, per provider (AWS, Google Cloud, OCI, Azure), level (`kms`, `hsm`) and key, the steps: create a new non-exportable key in the destination, grant only sign and read public key, check it, rotate, retire the software key. No plan imports material. Gaps are stated: AWS KMS keeps asymmetric keys only in its own HSMs, not in a CloudHSM custom key store, so CloudHSM is offered only for the CA key through step-ca's PKCS#11; step-ca has no OCI connector. |
| BK-KM21 | `possessio-keys migrate check` opens the current and the new key, has the new one sign, and refuses (exit 3) a destination with the same public key as the source (an import), a destination in this process's software, or, with `--want-hsm`, a destination outside an HSM. Every check is logged. |
| BK-KM22 | Rotation without downtime: for the assertion key the verifiers trust the new and the current public key before the gate switches, and the old one leaves after two minutes (assertions live 30 s at most); for the CA key a new intermediate signed by the root is trusted next to the current one, issuance moves to it and the old one leaves after its last certificate expires; for the sync key the root delegates to the new key while the old delegation is still valid, and a root that was in software is replaced in the local floor's `roots` with both present during the overlap. |
| BK-KM23 | `possessio-keys csr` builds the new intermediate's request signed by the destination key, without the key leaving the provider. |

## 4. Console

| Rule | Text |
| --- | --- |
| BK-KM30 | The "Signing keys" screen reads, read-only, the acceptance (`-keys-risk`) and optionally the headers of `.softkms` files (`-keys-dir`); the console mounts only `/etc/possessio/risk`, never the key files. |
| BK-KM31 | While any key is in software, `/api/session` carries `software_keys` and every screen shows a fixed red banner, with a link to the keys screen; when the acceptance is missing or out of date, the banner says so. |
| BK-KM32 | Choosing the virtual KMS in the console shows the full risk text, needs an admin, a ticked "I agree with the risk" and the hash of the text the page showed; the console records operator, purposes, backend and text hash in its signed trail and returns the commands for an admin to run as root on the server. The console writes nothing on the server (decision of 2026-12-01). |
| BK-KM33 | An acceptance recorded on the server (installer or `possessio-keys`) enters the console's signed trail once, with who, when and where it was accepted. |
| BK-KM34 | The migration wizard has one tab per provider, builds the plan with the operator's names (letters, digits and `._:/@=+-` only) and offers it as a file that starts with `exit 0`, so running it by mistake does nothing. |
| BK-KM35 | The keys screen and the plan state that a key that lived in software is rotated, never imported. |

## 5. Threats

| ID | Threat | Mitigation | Rules |
| --- | --- | --- | --- |
| ST-470 | Root on the protection server, or a read of the process memory, copies a software key without a trace and signs assertions, device certificates or bundles from anywhere | Accepted risk, only after reading it and agreeing; banner on every console screen; gate warning at every start; plan to move to a KMS or HSM and rotate | BK-KM03, BK-KM04, BK-KM05, BK-KM31 |
| ST-471 | A backup, VM snapshot or discarded disk holds the key file and the passphrase together | Passphrase in a separate file; risk text names backups and snapshots; rotation after migration | BK-KM01, BK-KM03, BK-KM22 |
| ST-472 | One key file is used for another purpose (the sync key signs assertions) | Purpose in the AEAD data and in the acceptance; `purpose=` checked | BK-KM01, BK-KM02 |
| ST-473 | A stolen key file is opened by guessing a weak passphrase offline | PBKDF2-SHA-256 with 600 000 iterations; 20 characters minimum; generated passphrase of 36 random bytes | BK-KM01 |
| ST-474 | Software keys run with no one having accepted, or with an acceptance of an older risk text, or someone else's name is used | Gate refuses without an acceptance covering the purpose and the current text; acceptance not writable by others; typed agreement and name in the installer; admin passkey in the console; signed trail | BK-KM03, BK-KM04, BK-KM06, BK-KM32, BK-KM33 |
| ST-475 | The operator "migrates" by importing the software key into the HSM and believes it is safe | No plan imports; check refuses the same public key; imported keys refused by the signers | BK-KM11, BK-KM20, BK-KM21 |
| ST-476 | The destination keeps the key in the provider's software or exportable while the operator believes it is in an HSM | `require-hsm=1`; exportable Azure keys refused; protection reported by the check | BK-KM11, BK-KM21 |
| ST-477 | Cloud credentials leak through environment variables or the command line | Files and fixed metadata addresses only | BK-KM12 |
| ST-478 | Rotation locks clients out: verifiers reject the new key, or devices with the old certificate are refused | Overlap in every plan: both keys or intermediates trusted until the old one has no valid use | BK-KM22 |
| ST-479 | A compromised console accepts the risk on its own or hides the banner | Console writes nothing on the server; the gate needs the server-side acceptance; banner reads the server's file; admin passkey for the console acceptance | BK-KM30, BK-KM31, BK-KM32 |
| ST-480 | A plan parameter injects a shell command into the generated file | Parameters limited to letters, digits and `._:/@=+-`; anything else becomes a placeholder; file starts with `exit 0` | BK-KM34 |
| ST-481 | A tampered or misrouted KMS endpoint returns a signature from another key or version | Version pinned; signature checked against the public key read at start; HTTPS only | BK-KM10 |
| ST-482 | The software key stays on disk after the migration | `retire` overwrites and removes the file and takes the purpose out of the acceptance; rotation instead of reuse, since erasure on SSD is not guaranteed | BK-KM07 |

## 6. Known gaps

- Signing sync bundles with a KMS reference (`sync sign --key-ref`) is not in Go yet; until then the sync key stays in the virtual KMS or is signed outside.
- The installer offers the local Vault as the virtual KMS for the gate key; the encrypted key file (`softkms`) and the CA and sync keys are set up from the console or `possessio-keys` after installation.
- The internal mTLS CA the installer generates (`/etc/possessio/ca`) is a file key and is not yet covered by this screen.
- The risk text exists in Portuguese only (the accepted version); the English interface says so.
- The cloud signers were tested against local fakes of each API, not against the real services.
