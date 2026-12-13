# Só do laboratório da base protegida (S-0053). Alpine traz /bin/sh para mostrar o shell que o exploit abre sem base.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPY envoy /usr/local/bin/envoy
USER 65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/envoy"]
