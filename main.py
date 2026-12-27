import os
import sqlite3
import secrets
import hashlib
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="My Free Fire API")

DB = "database.db"
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")


def connect():
    return sqlite3.connect(DB)


def setup():
    con = connect()
    con.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            key_hash TEXT PRIMARY KEY,
            active INTEGER DEFAULT 1
        )
    """)
    con.commit()
    con.close()


setup()


def hash_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


class LikeRequest(BaseModel):
    uid: str
    server: str = "IND"


@app.get("/")
def home():
    return {"status": "Backend running"}


@app.get("/health")
def health():
    return {"status": "OK"}


@app.post("/admin/login")
def admin_login(password: str = Header(None)):
    if not ADMIN_PASSWORD:
        raise HTTPException(503, "Admin password not configured")

    if password != ADMIN_PASSWORD:
        raise HTTPException(401, "Wrong password")

    return {"status": "Admin login successful"}


@app.post("/admin/create-key")
def create_key(password: str = Header(None)):
    if not ADMIN_PASSWORD or password != ADMIN_PASSWORD:
        raise HTTPException(401, "Unauthorized")

    key = "TZR-" + secrets.token_urlsafe(32)

    con = connect()
    con.execute(
        "INSERT INTO api_keys (key_hash, active) VALUES (?, 1)",
        (hash_key(key),)
    )
    con.commit()
    con.close()

    return {"api_key": key}


@app.post("/admin/revoke-key")
def revoke_key(key: str, password: str = Header(None)):
    if not ADMIN_PASSWORD or password != ADMIN_PASSWORD:
        raise HTTPException(401, "Unauthorized")

    con = connect()
    con.execute(
        "UPDATE api_keys SET active=0 WHERE key_hash=?",
        (hash_key(key),)
    )
    con.commit()
    con.close()

    return {"status": "Key revoked"}


@app.get("/like")
def like(uid: str, x_api_key: str = Header(None)):
    if not x_api_key:
        raise HTTPException(401, "API key required")

    con = connect()
    result = con.execute(
        "SELECT active FROM api_keys WHERE key_hash=?",
        (hash_key(x_api_key),)
    ).fetchone()
    con.close()

    if not result or result[0] != 1:
        raise HTTPException(403, "Invalid API key")

    return {
        "status": "API key verified",
        "uid": uid,
        "message": "Authorized Like API provider not configured yet"
    }
