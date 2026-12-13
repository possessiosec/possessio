# Receptor rsyslog com driver TLS (lmnsd_gtls) para o teste opcional `go test -tags rsyslog` (telemetry-questions.md Q4).
#   docker build -t possessio-test/rsyslog-tls:local -f rsyslog-tls.Dockerfile .
#   POSSESSIO_RSYSLOG_IMAGE=possessio-test/rsyslog-tls:local go test -timeout 5m -tags rsyslog -run Rsyslog ./telemetry/e2e/
FROM alpine:3.20@sha256:45e09956dc667c5eff3583c9d94830261fb1ca0be10a0a7db36266edf5de9e1d
RUN apk add --no-cache rsyslog=8.2404.0-r0 rsyslog-tls=8.2404.0-r0
ENTRYPOINT ["rsyslogd"]
