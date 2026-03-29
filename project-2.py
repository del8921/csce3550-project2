from http.server import BaseHTTPRequestHandler, HTTPServer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from urllib.parse import urlparse, parse_qs
import base64
import json
import jwt
import datetime
import sqlite3
import time

#server config
hostName = "localhost"
serverPort = 8080
DB_FILE = "totally_not_my_privateKeys.db"

#database helpers
def get_db():
    return sqlite3.connect(DB_FILE)

def init_db():
    """Initialize database and insert test keys"""
    conn = get_db()
    cur = conn.cursor()

    #create table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS keys(
        kid INTEGER PRIMARY KEY AUTOINCREMENT,
        key BLOB NOT NULL,
        exp INTEGER NOT NULL
        )
    """
    )
    conn.commit()

    now = int(time.time())

    #one expired and one valid key
    for exp in [now-10, now+3600]:
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cur.execute(
        "INSERT INTO keys (key, exp) VALUES (?, ?)",
        (pem, exp)
    )

    conn.commit()
    conn.close()


#util functions
def int_to_base64(value):
    """Convert an integer to a Base64URL-encoded string"""
    value_hex = format(value, 'x')
    # Ensure even length
    if len(value_hex) % 2 == 1:
        value_hex = '0' + value_hex
    value_bytes = bytes.fromhex(value_hex)
    encoded = base64.urlsafe_b64encode(value_bytes).rstrip(b'=')
    return encoded.decode('utf-8')

#http server
class MyServer(BaseHTTPRequestHandler):
    def do_PUT(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_PATCH(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_DELETE(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_HEAD(self):
        self.send_response(405)
        self.end_headers()
        return

    #POST /auth
    def do_POST(self):
        parsed_path = urlparse(self.path)
        params = parse_qs(parsed_path.query)

        if parsed_path.path == "/auth":
            conn = get_db()
            cur = conn.cursor()
            now = int(time.time())

            if 'expired' in params:
                cur.execute("SELECT kid, key FROM keys WHERE exp <= ? LIMIT 1", (now,))
            else:
                cur.execute("SELECT kid, key FROM keys WHERE exp > ? LIMIT 1", (now,))


            row = cur.fetchone()
            conn.close()

            if not row:
                self.send_response(404)
                self.end_headers()
                return

            kid, pem = row

            #load private key
            private_key = serialization.load_pem_private_key(pem, password=None)

            #JWT header & payload
            headers = {"kid": str(kid)}
            payload = {
                "user": "username",
                "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)
            }

            if 'expired' in params:
                payload["exp"] = datetime.datetime.utcnow() - datetime.timedelta(hours=1)

            #sign JWT
            token = jwt.encode(payload, private_key, algorithm="RS256", headers=headers)

            self.send_response(200)
            self.end_headers()
            self.wfile.write(token.encode("utf-8"))
            return

        self.send_response(405)
        self.end_headers()
        return

    #GET /.well-known/jwks.json
    def do_GET(self):
        if self.path == "/.well-known/jwks.json":
            conn = get_db()
            cur = conn.cursor()

            now = int(time.time())
            cur.execute("SELECT kid, key FROM keys WHERE exp > ?", (now,))
            rows = cur.fetchall()
            conn.close()

            keys = []

            for kid, pem in rows:
                private_key = serialization.load_pem_private_key(pem, password=None)
                public_numbers = private_key.public_key().public_numbers()

                keys.append({
                    "alg": "RS256",
                    "kty": "RSA",
                    "use": "sig",
                    "kid": str(kid),
                    "n": int_to_base64(public_numbers.n),
                    "e": int_to_base64(public_numbers.e),
                })

            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"keys": keys}).encode("utf-8"))
            return


        self.send_response(405)
        self.end_headers()
        return

#main
if __name__ == "__main__":
    init_db()

    webServer = HTTPServer((hostName, serverPort), MyServer)
    print(f"Server running at http://{hostName}:{serverPort}")
    
    try:
        webServer.serve_forever()
    except KeyboardInterrupt:
        pass

    webServer.server_close()


