"""Made-up company that identifies anyone (OpenID Connect), to test SSO.
It listens on 127.0.0.1:8090. It asks for the email and believes it: only good for tests."""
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

ROOT = "http://127.0.0.1:8090"
key = tempfile.NamedTemporaryFile(suffix=".pem")
subprocess.run(["openssl", "genrsa", "-out", key.name, "2048"], check=True, capture_output=True)
modulus = subprocess.run(["openssl", "rsa", "-in", key.name, "-noout", "-modulus"],
                        check=True, capture_output=True, text=True).stdout.split("=")[1].strip()
pending = {}


def b(d):
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def sign(data):
    t = b(json.dumps({"alg": "RS256", "kid": "1", "typ": "JWT"}).encode()) + "." + b(json.dumps(data).encode())
    f = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key.name], input=t.encode(),
                       check=True, capture_output=True).stdout
    return t + "." + b(f)


class Company(http.server.BaseHTTPRequestHandler):
    def reply(self, body, kind="application/json", status=200):
        body = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", kind)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = u.urlsplit(self.path)
        d = dict(u.parse_qsl(url.query))
        if url.path == "/.well-known/openid-configuration":
            self.reply({"issuer": ROOT, "authorization_endpoint": ROOT + "/login", "token_endpoint": ROOT + "/token",
                      "userinfo_endpoint": ROOT + "/userinfo", "jwks_uri": ROOT + "/keys",
                      "response_types_supported": ["code"], "subject_types_supported": ["public"],
                      "id_token_signing_alg_values_supported": ["RS256"], "scopes_supported": ["openid", "email", "profile"]})
        elif url.path == "/keys":
            self.reply({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "1", "e": "AQAB",
                                "n": b(bytes.fromhex(modulus))}]})
        elif url.path == "/login" and "email" not in d:
            fields = "".join(f'<input type=hidden name="{html.escape(k)}" value="{html.escape(v)}">' for k, v in d.items())
            self.reply(f"<!doctype html><title>Made-up company</title><h1>Made-up company</h1><form>{fields}"
                     "<label>Email <input name=email></label> <button>Log in</button></form>", "text/html; charset=utf-8")
        elif url.path == "/login":
            code = secrets.token_urlsafe(24)
            pending[code] = d
            back = d["redirect_uri"] + "?" + u.urlencode({"code": code, "state": d["state"]})
            self.send_response(302)
            self.send_header("location", back)
            self.end_headers()
        elif url.path == "/userinfo":
            email = u.unquote(self.headers["authorization"].split(" ")[1])
            self.reply({"sub": email, "email": email, "email_verified": True})
        else:
            self.reply({}, status=404)

    def do_POST(self):
        d = dict(u.parse_qsl(self.rfile.read(int(self.headers["content-length"])).decode()))
        p = pending.pop(d.get("code"), None)
        challenge = b(hashlib.sha256(d.get("code_verifier", "").encode()).digest())
        if not p or p.get("code_challenge", challenge) != challenge:
            return self.reply({"error": "invalid_grant"}, status=400)
        now = int(time.time())
        who = {"iss": ROOT, "aud": p["client_id"], "sub": p["email"], "email": p["email"], "email_verified": True,
                 "iat": now, "exp": now + 600}
        if "nonce" in p:
            who["nonce"] = p["nonce"]
        self.reply({"access_token": u.quote(p["email"]), "token_type": "Bearer", "expires_in": 600, "id_token": sign(who)})

    def log_message(self, *_):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 8090), Company).serve_forever()
