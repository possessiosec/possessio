#!/usr/bin/env python3
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
"""
Teste ponta a ponta do possessio-keycloak contra um Keycloak 26.x de verdade (distribuição zip, sem Docker).

Uso: python3 -I run.py <pasta do keycloak> <possessio-keycloak-provider.jar>
Precisa de: JDK 21 (ou 17) no PATH, keytool, python3 com `cryptography` e `requests`.
Sobe um gate falso (HTTPS, corpo assinado) e um receptor de webhook, configura um realm e roda os critérios
de aceite do idp.md §3 (1, 2, 4) e as regras BK-I10..I14, BK-I20..I25, BK-I40..I45. Nada aqui é de ambiente real.
"""
import base64, hashlib, hmac, http.server, json, os, re, secrets, shutil, ssl, subprocess, sys, tempfile, threading, time, urllib.parse
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
import datetime

KC_DIR, JAR = sys.argv[1], sys.argv[2]
KC = "http://127.0.0.1:8080"
REALM = "apps"
TOKEN_URL = f"{KC}/realms/{REALM}/protocol/openid-connect/token"
TMP = tempfile.mkdtemp(prefix="possessio-e2e-")
results = []

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def b64u_json(o): return b64u(json.dumps(o, separators=(",", ":")).encode())
def unb64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  [{detail}]"), flush=True)

# ---------- chaves ----------
def ec_key(): return ec.generate_private_key(ec.SECP256R1())
def jwk_of(k):
    n = k.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
def thumbprint(k):
    j = jwk_of(k)
    return b64u(hashlib.sha256(json.dumps({"crv": j["crv"], "kty": j["kty"], "x": j["x"], "y": j["y"]}, separators=(",", ":")).encode()).digest())
def es256(k, header, payload):
    inp = b64u_json(header) + "." + b64u_json(payload)
    r, s = decode_dss_signature(k.sign(inp.encode(), ec.ECDSA(hashes.SHA256())))
    return inp + "." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

def self_signed(key, cn, san_dns=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=30)))
    if san_dns: b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san_dns), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), False)
    return b.sign(key, hashes.SHA256())

EDGE = ec_key()
EDGE_KID = "edge-1"
with open(f"{TMP}/edge-jwks.json", "w") as f:
    json.dump({"keys": [dict(jwk_of(EDGE), kid=EDGE_KID, alg="ES256", use="sig")]}, f)
DEVICE_CERT_KEY = ec_key()
DEVICE_CERT = self_signed(DEVICE_CERT_KEY, "urn:example:device:d-1")
DEVICE_DER = DEVICE_CERT.public_bytes(serialization.Encoding.DER)
DEVICE_X5T = b64u(hashlib.sha256(DEVICE_DER).digest())

def edge_assertion(der=DEVICE_DER, key=EDGE, lifetime=30, rid=None):
    now = int(time.time())
    return es256(key, {"alg": "ES256", "typ": "possessio-edge-cert+jwt", "kid": EDGE_KID},
                 {"x5c": [base64.b64encode(der).decode()], "x5t#S256": b64u(hashlib.sha256(der).digest()),
                  "iat": now, "exp": now + lifetime, "rid": rid or secrets.token_hex(8), "iss": "https://edge.example.com"})

GATE_KEY = secrets.token_bytes(32)
REG_KEY = secrets.token_bytes(32)
def sign(key, kid, body):
    t = int(time.time())
    return f"t={t},kid={kid},v1={b64u(hmac.new(key, f'{t}.'.encode() + body, hashlib.sha256).digest())}"
def verify(key, kid, header, body):
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        exp = b64u(hmac.new(key, f"{parts['t']}.".encode() + body, hashlib.sha256).digest())
        return parts["kid"] == kid and hmac.compare_digest(exp, parts["v1"]) and abs(time.time() - int(parts["t"])) <= 60
    except Exception:
        return False

# ---------- gate falso + receptor de eventos (HTTPS) ----------
gate_state = {"registry": {}, "down": False, "calls": [], "events": [], "bad_sig": 0}
class Gate(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/v1/device-binding":
            if not verify(GATE_KEY, "g1", self.headers.get("Possessio-Signature", ""), body):
                gate_state["bad_sig"] += 1; return self.reply(401, {})
            req = json.loads(body); gate_state["calls"].append(req)
            if gate_state["down"]: return self.reply(503, {})
            rec = gate_state["registry"].get(req["jkt"])
            if rec is None: st = "unregistered"
            elif rec["state"] == "revoked": st = "revoked"
            elif rec["sub"] != req["sub"]: st = "mismatch"
            else: st = "registered"
            return self.reply(200, {"status": st, "device_id": rec["device_id"]} if rec else {"status": st})
        if self.path == "/v1/idp-events":
            ok = verify(REG_KEY, "r1", self.headers.get("Possessio-Signature", ""), body)
            gate_state["events"].append((ok, json.loads(body)))
            return self.reply(204, None)
        self.reply(404, {})
    def reply(self, code, obj):
        data = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers()
        if data: self.wfile.write(data)

gate_key = ec_key()
gate_cert = self_signed(gate_key, "localhost", "localhost")
open(f"{TMP}/gate.pem", "wb").write(gate_cert.public_bytes(serialization.Encoding.PEM))
open(f"{TMP}/gate.key", "wb").write(gate_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
subprocess.run(["keytool", "-importcert", "-noprompt", "-alias", "gate", "-file", f"{TMP}/gate.pem", "-keystore", f"{TMP}/gate-trust.p12",
                "-storetype", "PKCS12", "-storepass", "changeit"], check=True, capture_output=True)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gate)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{TMP}/gate.pem", f"{TMP}/gate.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
GATE_PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

# ---------- Keycloak ----------
shutil.copy(JAR, os.path.join(KC_DIR, "providers", "possessio-keycloak.jar"))
env = dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME="admin", KC_BOOTSTRAP_ADMIN_PASSWORD="admin-e2e")
env.pop("JAVA_TOOL_OPTIONS", None)
args = [os.path.join(KC_DIR, "bin", "kc.sh"), "start-dev", "--db=dev-mem", "--http-host=127.0.0.1", "--http-port=8080",
        "--spi-x509cert-lookup--provider=possessio",
        f"--spi-x509cert-lookup--possessio--jwks-file={TMP}/edge-jwks.json",
        "--spi-x509cert-lookup--possessio--issuer=https://edge.example.com",
        f"--spi-client-policy-executor--possessio-device-binding--gate-url=https://localhost:{GATE_PORT}",
        f"--spi-client-policy-executor--possessio-device-binding--gate-keys=g1:{b64u(GATE_KEY)}",
        f"--spi-client-policy-executor--possessio-device-binding--gate-truststore={TMP}/gate-trust.p12",
        "--spi-client-policy-executor--possessio-device-binding--gate-truststore-password=changeit",
        f"--spi-events-listener--possessio-revocation--webhook-url=https://localhost:{GATE_PORT}/v1/idp-events",
        f"--spi-events-listener--possessio-revocation--webhook-keys=r1:{b64u(REG_KEY)}",
        f"--spi-events-listener--possessio-revocation--webhook-truststore={TMP}/gate-trust.p12",
        "--spi-events-listener--possessio-revocation--webhook-truststore-password=changeit",
        "--spi-events-listener--possessio-revocation--base-delay-ms=200",
        f"--spi-realm-restapi-extension--possessio-events--keys=r1:{b64u(REG_KEY)}"]
log = open(f"{TMP}/keycloak.log", "w")
kc = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT)
try:
    for _ in range(180):
        try:
            if requests.get(f"{KC}/realms/master", timeout=2).status_code == 200: break
        except requests.RequestException: pass
        time.sleep(1)
    else:
        print(open(f"{TMP}/keycloak.log").read()[-4000:]); sys.exit("Keycloak não subiu")
    print("Keycloak no ar:", subprocess.run(["cat", os.path.join(KC_DIR, "version.txt")], capture_output=True, text=True).stdout.strip(), flush=True)

    tok = requests.post(f"{KC}/realms/master/protocol/openid-connect/token",
                        data={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin-e2e"}).json()["access_token"]
    A = {"Authorization": f"Bearer {tok}"}
    def admin(method, path, body=None, ok=(200, 201, 204)):
        r = requests.request(method, f"{KC}/admin/realms{path}", headers=A, json=body)
        if r.status_code not in ok: raise SystemExit(f"{method} {path}: {r.status_code} {r.text}")
        return r
    admin("POST", "", {"realm": REALM, "enabled": True, "eventsEnabled": True, "eventsListeners": ["jboss-logging", "possessio-revocation"],
                       "adminEventsEnabled": True, "adminEventsDetailsEnabled": True})
    admin("POST", f"/{REALM}/users", {"username": "alice", "enabled": True, "email": "alice@example.com", "firstName": "A", "lastName": "L",
                                      "emailVerified": True, "credentials": [{"type": "password", "value": "alice-pw", "temporary": False}]})
    alice = admin("GET", f"/{REALM}/users?username=alice").json()[0]["id"]
    admin("POST", f"/{REALM}/clients", {"clientId": "app", "publicClient": True, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
                                        "redirectUris": ["http://127.0.0.1/cb"], "attributes": {"dpop.bound.access.tokens": "true", "pkce.code.challenge.method": "S256"},
                                        "protocolMappers": [{"name": "possessio-binding-scope", "protocol": "openid-connect",
                                                             "protocolMapper": "possessio-binding-scope", "config": {"enroll-scope": "enroll"}}]})
    app = admin("GET", f"/{REALM}/clients?clientId=app").json()[0]["id"]
    admin("POST", f"/{REALM}/clients/{app}/roles", {"name": "possessio-device-binding"})
    admin("POST", f"/{REALM}/clients", {"clientId": "certbound", "publicClient": True, "directAccessGrantsEnabled": True, "standardFlowEnabled": False,
                                        "attributes": {"tls.client.certificate.bound.access.tokens": "true"}})
    admin("PUT", f"/{REALM}/client-policies/profiles", {"profiles": [{"name": "possessio", "executors": [
        {"executor": "possessio-device-binding", "configuration": {"allow-enrollment": True}}]}]})
    admin("PUT", f"/{REALM}/client-policies/policies", {"policies": [{"name": "possessio", "enabled": True,
        "conditions": [{"condition": "client-roles", "configuration": {"roles": ["possessio-device-binding"]}}], "profiles": ["possessio"]}]})

    # ---------- fluxo do app ----------
    def proof(k, htu=TOKEN_URL, htm="POST"):
        return es256(k, {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk_of(k)}, {"htm": htm, "htu": htu, "iat": int(time.time()), "jti": secrets.token_hex(12)})
    def login():
        s = requests.Session()
        verifier = b64u(secrets.token_bytes(32)); challenge = b64u(hashlib.sha256(verifier.encode()).digest())
        r = s.get(f"{KC}/realms/{REALM}/protocol/openid-connect/auth", params={"client_id": "app", "response_type": "code", "scope": "openid profile",
                  "redirect_uri": "http://127.0.0.1/cb", "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})
        action = re.search(r'action="([^"]+)"', r.text).group(1).replace("&amp;", "&")
        for ck in s.cookies: ck.secure = False  # o Keycloak marca Secure mesmo em http://127.0.0.1; o navegador aceita, o requests não
        r = s.post(action, data={"username": "alice", "password": "alice-pw"}, allow_redirects=False)
        if "Location" not in r.headers: raise SystemExit(f"login falhou: {r.status_code} {re.sub(chr(10), ' ', r.text)[:1500]}")
        code = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["Location"]).query)["code"][0]
        return code, verifier
    def code_token(k, headers=None):
        code, verifier = login()
        h = {"DPoP": proof(k)}; h.update(headers or {})
        return requests.post(TOKEN_URL, headers=h, data={"grant_type": "authorization_code", "client_id": "app", "code": code,
                                                         "redirect_uri": "http://127.0.0.1/cb", "code_verifier": verifier})
    def refresh(k, rt):
        return requests.post(TOKEN_URL, headers={"DPoP": proof(k)}, data={"grant_type": "refresh_token", "client_id": "app", "refresh_token": rt})
    def claims(at): return json.loads(unb64u(at.split(".")[1]))

    # BK-I21/I25: chave desconhecida → só enroll, com cnf.jkt
    k1 = ec_key()
    r = code_token(k1)
    check("token emitido para chave desconhecida", r.status_code == 200, r.text)
    c = claims(r.json()["access_token"])
    check("chave desconhecida recebe só o escopo enroll (BK-I21, BK-I25)", c.get("scope") == "enroll", c.get("scope"))
    check("token vinculado à chave DPoP (cnf.jkt)", c.get("cnf", {}).get("jkt") == thumbprint(k1), c.get("cnf"))
    check("gate recebeu sub, jkt e client_id assinados (BK-I24)", gate_state["calls"][-1] == {"sub": alice, "jkt": thumbprint(k1), "client_id": "app"}, gate_state["calls"][-1:])
    rt1 = r.json()["refresh_token"]

    # matrícula concluída → refresh dá escopo completo
    gate_state["registry"][thumbprint(k1)] = {"sub": alice, "state": "active", "device_id": "d-1"}
    r = refresh(k1, rt1)
    c = claims(r.json()["access_token"]) if r.status_code == 200 else {}
    check("depois da matrícula o refresh recebe o escopo completo (BK-I25)", r.status_code == 200 and "profile" in c.get("scope", "") and "enroll" not in c.get("scope", ""), r.text[:200])
    rt1 = r.json().get("refresh_token", rt1)

    # registrado no login → completo direto
    r = code_token(k1)
    check("chave registrada recebe escopo completo no código (BK-I21)", r.status_code == 200 and "profile" in claims(r.json()["access_token"]).get("scope", ""), r.text[:200])

    # BK-I22: asserção válida da borda leva x5t#S256 ao gate; x-ssl-client-cert forjado não
    r = code_token(k1, {"Possessio-Edge-Cert": edge_assertion()})
    check("asserção válida da borda envia x5t#S256 ao gate (BK-I22)", gate_state["calls"][-1].get("x5t#S256") == DEVICE_X5T, gate_state["calls"][-1])
    forged_pem = DEVICE_CERT.public_bytes(serialization.Encoding.PEM).decode()
    r = code_token(k1, {"x-ssl-client-cert": urllib.parse.quote(forged_pem), "ssl-client-verify": "SUCCESS",
                        "x-forwarded-client-cert": f"Hash={hashlib.sha256(DEVICE_DER).hexdigest()};Cert=\"{urllib.parse.quote(forged_pem)}\""})
    check("x-ssl-client-cert e XFCC forjados são ignorados (BK-I12)", "x5t#S256" not in gate_state["calls"][-1], gate_state["calls"][-1])
    r = code_token(k1, {"Possessio-Edge-Cert": edge_assertion(key=ec_key())})
    check("asserção assinada por outra chave é ignorada (BK-I11)", "x5t#S256" not in gate_state["calls"][-1], gate_state["calls"][-1])

    # critério 1 com um client que pede token vinculado a certificado (fora da configuração recomendada, BK-I23)
    def certbound(headers):
        return requests.post(TOKEN_URL, headers=headers, data={"grant_type": "password", "client_id": "certbound", "username": "alice", "password": "alice-pw"})
    r = certbound({"x-ssl-client-cert": urllib.parse.quote(forged_pem), "ssl-client-verify": "SUCCESS"})
    x5t = claims(r.json()["access_token"]).get("cnf", {}).get("x5t#S256") if r.status_code == 200 else None
    check("x-ssl-client-cert forjado nunca gera token vinculado a certificado (critério 1)", x5t is None, r.text[:200])
    rid = secrets.token_hex(8)
    r = certbound({"Possessio-Edge-Cert": edge_assertion(rid=rid)})
    x5t = claims(r.json()["access_token"]).get("cnf", {}).get("x5t#S256") if r.status_code == 200 else None
    check("Possessio-Edge-Cert válido gera cnf.x5t#S256 do certificado certo (BK-I10)", x5t == DEVICE_X5T, r.text[:200])
    r = certbound({"Possessio-Edge-Cert": edge_assertion(rid=rid)})
    check("asserção reaproveitada (mesmo rid) é recusada (BK-I11, BK-I14)", r.status_code != 200 or "x5t#S256" not in claims(r.json()["access_token"]).get("cnf", {}), r.text[:200])
    r = certbound({"Possessio-Edge-Cert": edge_assertion(lifetime=120)})
    check("asserção com vida acima de 30 s é recusada (BK-I14)", r.status_code != 200 or "x5t#S256" not in claims(r.json()["access_token"]).get("cnf", {}), r.text[:200])

    # BK-I20: sem proof DPoP → recusa
    code, verifier = login()
    r = requests.post(TOKEN_URL, data={"grant_type": "authorization_code", "client_id": "app", "code": code, "redirect_uri": "http://127.0.0.1/cb", "code_verifier": verifier})
    check("sem proof DPoP o token é recusado (BK-I20)", r.status_code == 400, f"{r.status_code} {r.text[:200]}")

    # revogado e de outro usuário → recusa
    k2 = ec_key(); gate_state["registry"][thumbprint(k2)] = {"sub": alice, "state": "revoked", "device_id": "d-2"}
    r = code_token(k2)
    check("aparelho revogado é recusado (BK-I21)", r.status_code == 400 and "access_token" not in r.text, f"{r.status_code} {r.text[:200]}")
    k3 = ec_key(); gate_state["registry"][thumbprint(k3)] = {"sub": "someone-else", "state": "active", "device_id": "d-3"}
    r = code_token(k3)
    check("chave de aparelho de outro usuário é recusada", r.status_code == 400 and "access_token" not in r.text, f"{r.status_code} {r.text[:200]}")

    # BK-I50: gate fora do ar → recusa (nunca escopo completo nem enroll)
    gate_state["down"] = True
    r = code_token(k1)
    # no grant de código o Keycloak 26.x converte todo erro de client policy em 400 invalid_grant; o motivo fica na descrição
    check("gate indisponível recusa o token do código (BK-I50)", r.status_code == 400 and "access_token" not in r.text
          and r.json().get("error_description") == "device binding unavailable", f"{r.status_code} {r.text[:200]}")
    r = refresh(k1, rt1)
    check("gate indisponível recusa o refresh com 503 (BK-I50)", r.status_code == 503 and "access_token" not in r.text, f"{r.status_code} {r.text[:200]}")
    gate_state["down"] = False

    # BK-I41/I45: aparelho revogado no cadastro encerra a sessão e o refresh para de funcionar
    k4 = ec_key(); gate_state["registry"][thumbprint(k4)] = {"sub": alice, "state": "active", "device_id": "d-4"}
    r = code_token(k4); rt4 = r.json()["refresh_token"]
    k5 = ec_key(); gate_state["registry"][thumbprint(k5)] = {"sub": alice, "state": "active", "device_id": "d-5"}
    r = code_token(k5); rt5 = r.json()["refresh_token"]
    url = f"{KC}/realms/{REALM}/possessio-events/device-revoked"
    body = json.dumps({"event": "device_revoked", "event_id": secrets.token_hex(8), "sub": alice, "jkt": thumbprint(k4), "device_id": "d-4"}).encode()
    r = requests.post(url, data=body, headers={"Content-Type": "application/json"})
    check("device-revoked sem assinatura é recusado (BK-I42)", r.status_code == 401, f"{r.status_code} {r.text}")
    r = requests.post(url, data=body, headers={"Content-Type": "application/json", "Possessio-Signature": sign(secrets.token_bytes(32), "r1", body)})
    check("device-revoked com chave errada é recusado (BK-I43)", r.status_code == 401, f"{r.status_code} {r.text}")
    r = requests.post(url, data=body, headers={"Content-Type": "application/json", "Possessio-Signature": sign(REG_KEY, "r1", body)})
    check("device-revoked assinado encerra a sessão do aparelho (BK-I41)", r.status_code == 200 and r.json().get("revoked_sessions", 0) >= 1, f"{r.status_code} {r.text}")
    r2 = requests.post(url, data=body, headers={"Content-Type": "application/json", "Possessio-Signature": sign(REG_KEY, "r1", body)})
    check("o mesmo event_id não é aplicado duas vezes (BK-I45)", r2.status_code == 200 and r2.json().get("duplicate") is True, r2.text)
    r = refresh(k4, rt4)
    check("refresh do aparelho revogado para de funcionar (critério 4)", r.status_code == 400, f"{r.status_code} {r.text[:200]}")
    r = refresh(k5, rt5)
    check("sessão de outro aparelho do mesmo usuário continua", r.status_code == 200, f"{r.status_code} {r.text[:200]}")

    # BK-I40/I44: eventos de saída assinados, só identificadores
    gate_state["events"].clear()
    admin("PUT", f"/{REALM}/users/{alice}/reset-password", {"type": "password", "value": "alice-pw2", "temporary": False})
    admin("PUT", f"/{REALM}/users/{alice}", {"enabled": False})
    admin("POST", f"/{REALM}/users/{alice}/logout")
    for _ in range(50):
        if len(gate_state["events"]) >= 3: break
        time.sleep(0.2)
    kinds = sorted(e[1]["event"] for e in gate_state["events"])
    check("eventos de senha, desativação e logout chegam ao cadastro (BK-I40)", {"password_changed", "user_disabled", "logout"} <= set(kinds), kinds)
    check("todos os eventos chegam assinados (BK-I43)", gate_state["events"] and all(ok for ok, _ in gate_state["events"]), gate_state["events"])
    check("eventos levam só identificadores (BK-I44)", all(set(e.keys()) == {"event", "event_id", "realm", "sub", "at"} and e["sub"] == alice for _, e in gate_state["events"]), gate_state["events"])
    check("o gate nunca recebeu chamada sem assinatura válida", gate_state["bad_sig"] == 0, gate_state["bad_sig"])
finally:
    kc.terminate()
    try: kc.wait(30)
    except subprocess.TimeoutExpired: kc.kill()
    os.remove(os.path.join(KC_DIR, "providers", "possessio-keycloak.jar"))

failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passaram")
if failed:
    print("log do Keycloak:", f"{TMP}/keycloak.log")
    sys.exit(1)
