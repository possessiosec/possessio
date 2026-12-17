# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Diz por quais leituras deste runtime o token do laboratório aparece no pedido recebido.
import base64, json, os, re
from urllib.parse import unquote, unquote_plus
from flask import Flask, jsonify, request

needle, app = os.environ["NEEDLE"], Flask(__name__)


def leaves(v, how, out):
    if isinstance(v, dict):
        for k, x in v.items():
            out.append((how, str(k)))
            leaves(x, how, out)
    elif isinstance(v, (list, tuple)):
        for x in v:
            leaves(x, how, out)
    elif isinstance(v, str):
        out.append((how, v))


def b64(v):
    return base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8", "replace")


def b64url(v):
    return base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)).decode("utf-8", "replace")


@app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
@app.route("/<path:p>", methods=["GET", "POST"])
def answer(p):
    vals, hit = [], set()
    raw = request.get_data(cache=True, parse_form_data=False)
    leaves(request.args.to_dict(flat=False), "query", vals)
    leaves(request.form.to_dict(flat=False), "form", vals)
    leaves(request.cookies.to_dict(flat=False), "cookie", vals)
    leaves([v for k, v in request.headers.items() if k.lower() != "cookie"], "header", vals)
    leaves(p.split("/"), "path", vals)
    vals.append(("raw", raw.decode("utf-8", "replace")))
    leaves(request.get_json(force=True, silent=True), "json", vals)
    for f in request.files.values():
        vals.append(("file", f.read().decode("utf-8", "replace")))
    join = {}  # cookies em pedaços, juntados pelo índice
    for k, v in request.cookies.items():
        m = re.fullmatch(r"(.*)\.(\d{1,4})", k)
        if m:
            join.setdefault(m[1], {})[int(m[2])] = v
    for q in join.values():
        vals.append(("cookie-join", "".join(q[i] for i in sorted(q))))
    for _ in range(3):
        nxt = []
        for how, v in vals:
            if needle in v:
                hit.add(how)
                continue
            if len(v) < 24:
                continue
            for n, f in (("url", unquote), ("form", unquote_plus), ("b64", b64), ("b64url", b64url)):
                try:
                    d = f(v)
                    if d != v:
                        nxt.append((how + ">" + n, d))
                except Exception:
                    pass
            try:
                leaves(json.loads(v), how + ">json", nxt)
            except Exception:
                pass
        vals = nxt
    return jsonify(sorted(hit))
