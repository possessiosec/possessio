# Attestation lab: App Attest from a physical iPhone

[Português](README.pt-BR.md)

App Attest does not exist in the simulator. This lab asks a physical iPhone for an attestation through the SDK
(`PossessioBridge.AppAttestAttestor`) and checks the object with the production verifier (`go/attest`) against the
pinned Apple root.

## What runs

1. `possessio-attestlab challenge` issues 32 random bytes.
2. The app in `ios/` (one file) creates a P-256 key, computes the JWK thumbprint, computes
   `SHA-256("possessio-attest-v1.<challenge>.<jkt>.-")` as the server does, and calls the SDK attestor, which calls
   `DCAppAttestService.generateKey` and `attestKey`. It writes the object, the key id, the challenge and the
   thumbprint to `Documents/attest.json`.
3. The Mac copies the file and `possessio-attestlab verify` runs `AppAttestVerifier.Verify`: chain to the pinned
   root, nonce, key id, app id hash, counter, environment. It then repeats the verification with another challenge
   and with another bundle id; both must be refused.

`run.sh` does the three steps. It needs a paid Apple Developer Program team (a personal team cannot sign the App
Attest entitlement), Xcode, xcodegen and the phone plugged in, unlocked, in Developer Mode.

## Recorded runs

Two attestations from 2026-12-09, iPhone 17 Pro, iOS 27.2.1. Only the verification summaries (`*.verify.json`) are in
`results/`: the attestation object carries the App ID (Apple Team ID and bundle) inside Apple's receipt and
certificate, so `run.sh` writes `*.attest.json` locally and `.gitignore` keeps it out of the repository.

| File | Entitlement | Strict verifier (production only) | With `-allow-development` |
|---|---|---|---|
| `20261209-iphone-prod` | `production` | accepted, environment `production` | not needed |
| `20261209-iphone-dev` | `development` | refused, reason `environment` | accepted, environment `development` |

For both: another challenge is refused (`nonce`), another DPoP key thumbprint is refused (`nonce`), another bundle
id is refused (`rpId`), and the same object six months later is refused (`chain`), because the certificate Apple
issues for the attested key is short-lived. To repeat the check with your own paid team: run `run.sh` with
`ATTESTLAB_TEAM` and `ATTESTLAB_DEVICE`, then `possessio-attestlab verify -team "$ATTESTLAB_TEAM" -bundle <bundle>
-in results/<run>.attest.json` on the local recording. There is no test in the `go` lane that replays a recording.

The pinned root (`AppleAppAttestationSHA256` in `go/attest/roots.go`) was compared again on 2026-12-09 with the
certificate served at `https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem`: same SHA-256,
`1cb9823b…6242c932`.

## What this does not show

- One phone, one iOS version, one team. It shows the verifier accepts what a real device produces and refuses the
  four variations above; it is not a study of devices.
- The object reached the verifier as a file. The enrollment service (`possessio-enroll`) uses the same verifier,
  but this lab does not go through its HTTP interface.
- The DPoP key here is a software key made for the run. Binding the attested key to a Secure Enclave DPoP key is
  the SDK's job and is not exercised by this app.
- No assertion (`generateAssertion`) is requested, so the counter check runs only on the attestation's zero.
- Android Key Attestation has no recorded run from a physical device.
