# Possessio release signing key

`release-signing.pub.pem` is the public half of the key that signs `possessio-sensor-SHA256SUMS` in every release
(ECDSA P-256, `openssl dgst -sha256`). The one-command installer pins it and refuses packages whose list is not
signed by it. The same key, and its SHA-256 fingerprint, is published at https://possessiosec.com/keys/ so that
it can be checked outside GitHub.

The private half is the `POSSESSIO_SENSOR_SIGNING_KEY` secret of the `release` environment of the
repository, which requires the maintainer's approval for each release, plus one offline backup kept by the
maintainer. A key change is a commit to this file and shows in the public history.

Fingerprint (`sha256sum release-signing.pub.pem`, the installer prints the same value on every run):

    0457f115251d7b547bee5a0589571cfe76d818cd686b1b64d72b870ab313f867
