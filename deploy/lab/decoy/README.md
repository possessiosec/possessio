# Decoy laboratory

**English** · [Português (Brasil)](README.pt-BR.md)

Hidden decoys inserted into HTML pages by the edge (page-insertion.md §3, §10). No container is needed:

```bash
cd go && go run ./cmd/possessio-decoylab -users 50 -out decoylab.json
```

The lab starts a toy legacy backend, a toy deception zone, the `possessio-decoy` ext_proc server over gRPC and an edge that drives it the way Envoy does (static mode, `mode_override`, header and body mutations, the route re-pick on `possessio-deceive-divert`). It runs twice, in `observe` and in `enforce`, and exits 1 if any check fails. What it checks:

- ordinary users, who follow only visible links and resubmit every hidden field unchanged (a browser, a password manager and a screen reader at once), trip nothing and are never diverted;
- the backend never sees a decoy field, and real hidden fields still reach it;
- the page carries the four decoys, its original bytes are intact and in order, no script or style was added, SRI and CSP are untouched, `Cache-Control` became `private` and the `ETag` weak; a gzip page comes back re-encoded with decoys; decoys differ per client;
- a 3.4 MB page, a brotli page, a page without `</body>` and a JSON answer pass byte for byte;
- an attacker (every href, every path in a comment, the key in a comment as a bearer token, tempting fields flipped) trips all four kinds; a link relayed to another machine is reported as issued to another client;
- in `observe` nobody is diverted; in `enforce` the attacker lands in the zone, stays there, and the zone learns which decoy was touched.

Running the service:

```bash
possessio-decoy keygen > decoy.keys && chmod 600 decoy.keys
possessio-decoy check -config deploy/lab/decoy/decoy.json -keys decoy.keys
possessio-decoy serve -config deploy/lab/decoy/decoy.json -keys decoy.keys -mode-file decoy-mode.json
```

`decoy-mode.json` holds `{"mode":"observe"}`, `{"mode":"enforce"}` or `{"mode":"off"}` and is re-read every 10 seconds. To rotate the key, put the new key on the first line of `decoy.keys` and keep the old one below it until `token_days` have passed. The Envoy fragment is [envoy-decoy.yaml](envoy-decoy.yaml).
