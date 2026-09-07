"""Intentionally vulnerable demo app (fake credentials, do not copy)."""
import hashlib
import os

import requests

API_KEY = "k9f2m7qxz4tlewp8snr01ac"
DATABASE_URL = "postgres://admin:s3cr3t-p4ss@db.internal:5432/app"
SESSION_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"


def run_query(user_input):
    # FIXME: everything below is deliberately insecure demo code
    eval(user_input)
    os.system("ls " + user_input)
    requests.get("https://api.internal/status", verify=False)
    return hashlib.md5(user_input.encode()).hexdigest()
