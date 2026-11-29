"""Run:  python gateway/hash_password.py   then paste the output into .env as AUTH_PASSWORD_HASH."""
import getpass, hashlib, secrets
pw = getpass.getpass("Choose a password: ")
salt, iters = secrets.token_hex(16), 200000
print("AUTH_PASSWORD_HASH=pbkdf2:%d:%s:%s" % (iters, salt, hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), iters).hex()))
print("SESSION_SECRET=" + secrets.token_hex(32))