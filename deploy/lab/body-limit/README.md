# Body limit per application on a real Envoy (BK-UL01, BK-UL06)

This checks that two applications with different limits get 200 at the limit and 413 at limit+1, over HTTP/1.1 (with `content-length` and chunked) and HTTP/2, with the real `possessio-waf` in front. See [l7-dos.md §10](../../../spec/suite/l7-dos.md#10-body-limit-per-application-bk-ul).

1. Write an `apps.env` with two applications, one of them with `POSSESSIO_APP_2_BODY_LIMIT=262144`, and render it: `sh deploy/container/apps.sh render apps.env gate.json envoy.yaml`.
2. Build the test config from the rendered virtual hosts: `sh gera-envoy.sh envoy.yaml envoy-teste.yaml`. The virtual hosts, the listener buffer, the HTTP/2 window and the stream count come from the rendered file unchanged. The filters point to the WAF and to `ulsrv`, a test ext_authz and backend that report how many body bytes they got.
3. Build `ulsrv` and `possessio-waf` for linux. Run Envoy, the WAF (`serve -listen 127.0.0.1:19192`) and `ulsrv` in one network namespace, with Envoy published on `127.0.0.1:10000`.
4. Run `./fronteira.sh` (multipart with `content-length`) and `./fronteira-sem-cl.sh` (no `content-length`, no `content-type`).

`ulsrv` answers 204 and reports the bytes it saw in the response headers (`x-len`, `x-authz-seen`, `x-authz-partial`), so at the limit the scripts print 204. The run recorded in l7-dos.md §10 used an earlier `ulsrv` that wrote the same counts in a 200 body.
