FROM php:8.4-cli-alpine@sha256:956b490b27ee583db3b5dc85b23dcec5103e03a87bdc32504350490349489f02
COPY index.php /app/index.php
ENV PHP_CLI_SERVER_WORKERS=4
CMD ["php", "-d", "max_input_vars=1000", "-S", "0.0.0.0:8080", "/app/index.php"]
