"""Empresa inventada que identifica a cualquiera (OpenID Connect), para probar el SSO.
Escucha en 127.0.0.1:8090. Pregunta el correo y se lo cree: solo sirve para pruebas."""
import base64
import hashlib
import html
import http.server
import json
import secrets
import subprocess
import tempfile
import time
import urllib.parse as u

RAIZ = "http://127.0.0.1:8090"
clave = tempfile.NamedTemporaryFile(suffix=".pem")
subprocess.run(["openssl", "genrsa", "-out", clave.name, "2048"], check=True, capture_output=True)
modulo = subprocess.run(["openssl", "rsa", "-in", clave.name, "-noout", "-modulus"],
                        check=True, capture_output=True, text=True).stdout.split("=")[1].strip()
pendientes = {}


def b(d):
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def firmar(datos):
    t = b(json.dumps({"alg": "RS256", "kid": "1", "typ": "JWT"}).encode()) + "." + b(json.dumps(datos).encode())
    f = subprocess.run(["openssl", "dgst", "-sha256", "-sign", clave.name], input=t.encode(),
                       check=True, capture_output=True).stdout
    return t + "." + b(f)


class Empresa(http.server.BaseHTTPRequestHandler):
    def dar(self, cuerpo, tipo="application/json", estado=200):
        cuerpo = cuerpo.encode() if isinstance(cuerpo, str) else json.dumps(cuerpo).encode()
        self.send_response(estado)
        self.send_header("content-type", tipo)
        self.send_header("content-length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_GET(self):
        url = u.urlsplit(self.path)
        d = dict(u.parse_qsl(url.query))
        if url.path == "/.well-known/openid-configuration":
            self.dar({"issuer": RAIZ, "authorization_endpoint": RAIZ + "/entrar", "token_endpoint": RAIZ + "/ficha",
                      "userinfo_endpoint": RAIZ + "/persona", "jwks_uri": RAIZ + "/claves",
                      "response_types_supported": ["code"], "subject_types_supported": ["public"],
                      "id_token_signing_alg_values_supported": ["RS256"], "scopes_supported": ["openid", "email", "profile"]})
        elif url.path == "/claves":
            self.dar({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "1", "e": "AQAB",
                                "n": b(bytes.fromhex(modulo))}]})
        elif url.path == "/entrar" and "correo" not in d:
            campos = "".join(f'<input type=hidden name="{html.escape(k)}" value="{html.escape(v)}">' for k, v in d.items())
            self.dar(f"<!doctype html><title>Empresa inventada</title><h1>Empresa inventada</h1><form>{campos}"
                     "<label>Correo <input name=correo></label> <button>Entrar</button></form>", "text/html; charset=utf-8")
        elif url.path == "/entrar":
            codigo = secrets.token_urlsafe(24)
            pendientes[codigo] = d
            vuelta = d["redirect_uri"] + "?" + u.urlencode({"code": codigo, "state": d["state"]})
            self.send_response(302)
            self.send_header("location", vuelta)
            self.end_headers()
        elif url.path == "/persona":
            correo = u.unquote(self.headers["authorization"].split(" ")[1])
            self.dar({"sub": correo, "email": correo, "email_verified": True})
        else:
            self.dar({}, estado=404)

    def do_POST(self):
        d = dict(u.parse_qsl(self.rfile.read(int(self.headers["content-length"])).decode()))
        p = pendientes.pop(d.get("code"), None)
        reto = b(hashlib.sha256(d.get("code_verifier", "").encode()).digest())
        if not p or p.get("code_challenge", reto) != reto:
            return self.dar({"error": "invalid_grant"}, estado=400)
        ahora = int(time.time())
        quien = {"iss": RAIZ, "aud": p["client_id"], "sub": p["correo"], "email": p["correo"], "email_verified": True,
                 "iat": ahora, "exp": ahora + 600}
        if "nonce" in p:
            quien["nonce"] = p["nonce"]
        self.dar({"access_token": u.quote(p["correo"]), "token_type": "Bearer", "expires_in": 600, "id_token": firmar(quien)})

    def log_message(self, *_):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 8090), Empresa).serve_forever()
