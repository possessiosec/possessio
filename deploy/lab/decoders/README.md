# The gate's reading against real decoders

**English** · [Português (Brasil)](README.pt-BR.md)

The gate refuses a bound token found outside `Authorization` (`token.OUTSIDE_AUTHORIZATION`). That holds only if the gate reads a request the way the backend does. This lab checks it.

Each case is a random request that carries a bound token in one of ten places (query value, query name, path, cookie, split cookie, header, form, JSON, multipart, plain text), wrapped in zero to three random encodings, sometimes with bytes changed, compressed or in UTF-16. The same bytes go to four real backends and to the real gate on a route in `monitor`:

| Backend | What it reads |
|---|---|
| PHP 8.4 | `$_GET`, `$_POST`, `$_COOKIE`, headers, path, raw body, `json_decode` |
| Node 24, Express 5 | `qs`, `body-parser`, `cookie-parser`, `multer`, headers, path, raw body |
| Python 3.13, Flask 3 | `request.args`, `form`, `files`, `cookies`, JSON, headers, path, raw body |
| Java 21, Tomcat 11 | `getParameterMap`, cookies, headers, path, raw body |

Each backend then applies its own percent, base64 and JSON decoders to every value it read, up to two more times. A **miss** is a request in which at least one backend ends up holding the token and the gate forwarded it. Any miss makes the run fail.

```sh
deploy/lab/decoders/run.sh 20000 20261217   # cases, seed
```

The token is new in every run, so a seed repeats the wrapping and the place, not the exact bytes.

**What it does not cover.** Encodings an application invents (hex, encryption, compression inside a value), values joined by the application from different places, bodies larger than the edge sends to the gate, and other runtimes. A backend that answers with an error counts as not reading the token.
