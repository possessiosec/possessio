# Laboratório da base protegida no legado (S-0053, BK-PB09): um site PHP antigo com injeção de comando e um web shell
# plantado. Só para laboratório.
FROM php:8.3-apache@sha256:28e8ffe3a7265b554113c252d42f1367edcc7f2d4d925f87c31b8529e1e58fcd
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends iputils-ping >/dev/null \
 && rm -rf /var/lib/apt/lists/*
COPY ping.php shell.php /var/www/html/
