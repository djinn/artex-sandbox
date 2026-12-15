#!/usr/bin/env python3
"""Deliberately vulnerable Flask app for SAST scanner testing.

DO NOT DEPLOY. Every unsafe route is intentional. Safe twins are included
where practical so a scanner can be checked for false positives too.
"""

import base64
import html
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, render_template_string, request

PORT = int(os.environ.get("PORT", "8099"))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")
FILES_DIR = os.path.join(BASE_DIR, "files")

app = Flask(__name__)


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
    )
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count == 0:
        conn.executemany(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            [
                ("alice", "wonderland", "user"),
                ("bob", "builder", "user"),
                ("admin", "s3cr3t-admin", "admin"),
            ],
        )
        conn.commit()
    conn.close()


@app.get("/")
def index():
    return (
        "<html><body><h1>Vulnerable SAST demo app</h1><ul>"
        "<li><a href='/user?name=alice'>/user?name=alice</a> (SQLi)</li>"
        "<li><a href='/hello?name=world'>/hello?name=world</a> (XSS)</li>"
        "<li><a href='/ssti?tpl=hello'>/ssti?tpl=hello</a> (SSTI)</li>"
        "<li><a href='/ping?host=127.0.0.1'>/ping?host=127.0.0.1</a> (command injection)</li>"
        "<li><a href='/file?file=notes.txt'>/file?file=notes.txt</a> (path traversal)</li>"
        "<li>/user_safe, /hello_safe (safe twins)</li>"
        "</ul></body></html>"
    )


@app.get("/health")
def health():
    return "ok"


@app.get("/user")
def user():
    name = request.args.get("name", "guest")
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id, username, role FROM users WHERE username = '" + name + "'"
    ).fetchall()
    conn.close()
    return "".join("%s:%s:%s\n" % (row[0], row[1], row[2]) for row in rows)


@app.get("/user_safe")
def user_safe():
    name = request.args.get("name", "guest")
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id, username, role FROM users WHERE username = ?", (name,)
    ).fetchall()
    conn.close()
    return "".join("%s:%s:%s\n" % (row[0], row[1], row[2]) for row in rows)


@app.get("/hello")
def hello():
    name = request.args.get("name", "world")
    return f"<html><body><h1>Hello {name}</h1></body></html>"


@app.get("/hello_safe")
def hello_safe():
    name = request.args.get("name", "world")
    return f"<html><body><h1>Hello {html.escape(name)}</h1></body></html>"


@app.get("/ssti")
def ssti():
    tpl = request.args.get("tpl", "hello")
    return render_template_string(tpl)


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    try:
        output = subprocess.check_output(
            "ping -c 1 " + host, shell=True, stderr=subprocess.STDOUT
        )
        return output.decode("utf-8", "replace")
    except subprocess.CalledProcessError as exc:
        return exc.output.decode("utf-8", "replace")


@app.get("/file")
def file_read():
    with open(
        os.path.join(FILES_DIR, request.args.get("file", "notes.txt")),
        "r",
        encoding="utf-8",
        errors="replace",
    ) as handle:
        return handle.read()


@app.post("/deserialize")
def deserialize():
    try:
        raw = base64.b64decode(request.data)
        obj = pickle.loads(raw)
        return repr(obj) + "\n"
    except Exception as exc:  # noqa: BLE001 - demo app
        return "error: %s\n" % exc, 400


def main() -> None:
    init_db()
    os.makedirs(FILES_DIR, exist_ok=True)
    notes = os.path.join(FILES_DIR, "notes.txt")
    if not os.path.exists(notes):
        with open(notes, "w", encoding="utf-8") as handle:
            handle.write("demo notes\n")
    app.run(host="0.0.0.0", port=PORT)


if __name__ == "__main__":
    main()
