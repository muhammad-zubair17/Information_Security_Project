import sqlite3
from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN
                    ('investigator','analyst','supervisor','court','admin')),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL NOT NULL DEFAULT 0
);

-- Feeds the live security console later.
CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    kind     TEXT NOT NULL,
    severity TEXT NOT NULL,      -- info | warn | critical
    username TEXT,
    ip       TEXT,
    message  TEXT NOT NULL
);

-- Each user's keypair. The private key is stored ENCRYPTED under their password.
CREATE TABLE IF NOT EXISTS user_keys (
    user_id         INTEGER PRIMARY KEY REFERENCES users(id),
    public_key      BLOB NOT NULL,
    enc_private_key BLOB NOT NULL
);

-- Ed25519 signing keypair per user (private key encrypted under the password).
CREATE TABLE IF NOT EXISTS sign_keys (
    user_id         INTEGER PRIMARY KEY REFERENCES users(id),
    public_key      BLOB NOT NULL,
    enc_private_key BLOB NOT NULL
);

-- Tamper-evident custody ledger (hash chain, each entry signed).
CREATE TABLE IF NOT EXISTS ledger (
    seq        INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,              -- milliseconds
    case_id    TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    actor      TEXT NOT NULL,
    payload    TEXT NOT NULL,                 -- canonical JSON
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    sig        TEXT NOT NULL
);

-- Supervisor-signed Merkle roots over the ledger.
CREATE TABLE IF NOT EXISTS checkpoints (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    upto_seq    INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,
    ts          INTEGER NOT NULL,
    supervisor  TEXT NOT NULL,
    sig         TEXT NOT NULL
);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(e=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_app(app):
    app.teardown_appcontext(close_db)
    with app.app_context():
        get_db().executescript(SCHEMA)

# RULE for every query we write: use ? placeholders, never string formatting.
# That is what prevents SQL injection (Integrity | OWASP: Insecure Design).