"""Generate a small, deliberately-vulnerable demo repository.

Useful for trying Warden end-to-end without pointing it at a real project.
The demo intentionally contains hard-coded credentials, an SQL-injection-style
unsafe query, an out-of-date dependency, and a Terraform misconfiguration, so
that real engines (gitleaks, semgrep, osv, trivy, checkov, zizmor) produce
findings you can normalize and compare.
"""

from __future__ import annotations

import os
import subprocess

_DEMO_FILES = {
    "app.py": '''\
import sqlite3
import subprocess
import os

# Deliberately insecure example code for demonstration purposes only.

AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"

DB_HOST = "db.internal.example.com"
DB_PASSWORD = "supersecret-db-password"


def search(query):
    """Tainted data flow: user input reaches an SQL statement unsafely."""
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # BAD: string interpolation into SQL (SQL injection)
    cur.execute("SELECT * FROM records WHERE title LIKE '%" + query + "%'")
    return cur.fetchall()


def run_command(user_input):
    # BAD: user input reaches a shell
    subprocess.run("echo " + user_input, shell=True)
''',
    "config.py": """\
# NOTE: these are placeholders used by the demo generator to exercise scanners.
OPENAI_API_KEY = "sk-proj-placeholder-0123456789abcdef0123456789abcdef"
SLACK_WEBHOOK = "https://hooks.invalid.example/webhooks/EXAMPLE/sample"
""",
    "requirements.txt": """\
requests==2.20.0
Flask==1.1.2
urllib3==1.24.3
""",
    "infra/main.tf": """\
resource "aws_s3_bucket" "example" {
  bucket = "my-tf-test-bucket"
  acl    = "public-read"   # BAD: publicly readable bucket

  tags = {
    Name        = "My bucket"
    Environment = "dev"
  }
}

resource "aws_security_group" "allow_all" {
  name        = "allow_all"
  description = "BAD: wide-open ingress"

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
    "Dockerfile": """\
FROM python:3.8-slim
USER root            # BAD: container runs as root
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . /app
WORKDIR /app
EXPOSE 5000
CMD ["python", "app.py"]
""",
    ".github/workflows/ci.yml": """\
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    permissions: write-all     # BAD: excessive workflow permissions
    steps:
      - uses: actions/checkout@v2   # BAD: unpinned mutable action tag
        with:
          persist-credentials: true
      - name: Run a script
        run: |
          echo "ref: ${{ github.ref }}"
          echo "title: ${{ github.event.head_commit.message }}"  # BAD: template injection
""",
}


def create_demo_repo(dest: str = "demo-app", git_init: bool = False) -> str:
    path = os.path.abspath(os.path.expanduser(dest))
    os.makedirs(path, exist_ok=True)
    for rel, content in _DEMO_FILES.items():
        full = os.path.join(path, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(content.lstrip("\n"))
    if git_init:
        subprocess.run(["git", "init", "-q"], cwd=path, check=True)
        subprocess.run(["git", "add", "-A"], cwd=path, check=True)
    return path
