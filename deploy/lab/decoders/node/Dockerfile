FROM oven/bun:1-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b AS deps
WORKDIR /app
RUN bun add express@5 cookie-parser@1 multer@2
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
WORKDIR /app
COPY --from=deps /app/node_modules node_modules
COPY server.js .
CMD ["node", "--max-http-header-size=65536", "server.js"]
