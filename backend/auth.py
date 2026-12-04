from datetime import time
import os
import secrets

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

from . import models
from .database import get_db

SESSION_COOKIE = "session"

# SECURE: session settings (OWASP Session Management Cheat Sheet)
IDLE_TIMEOUT = 30 * 60  # 30 minutes of inactivity
ABSOLUTE_TIMEOUT = 8 * 60 * 60  # 24 hours even with activity

# Decure flag: the cookkie is only sent through HTTPS. 
# if a browser drops it it sets to false
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"

# Cookie flags used when the cookie is set and deleted
COOKIE_OPTIONS = dict(
    httponly=True,  # prevents JavaScript from reading the cookie (XSS mitigation)
    secure=COOKIE_SECURE,  # only sent over HTTPS
    samesite="lax",  # prevents CSRF attacks
    path="/",  # cookie is sent for all paths
)

# SECURE: server side session store kept in memory
sessions : dict[str, dict] = {}

# SECURE: passwords are hashed with Argon2id before being stored in the database
ph = PasswordHasher()

DUMMYPASSWORD = ph.hash("dummy_password")  # SECURE: dummy password hash to use for timing attack mitigation

def hash_password(password: str) -> str:
    # Returns the Argon2id hash of the password
    return ph.hash(password)


def verify_password(stored: str, password: str) -> bool:
    # SECURE: Use Argon2id to verify the password
    try:
        return ph.verify(stored, password)
    except (VerificationError, InvalidHashError):
        return False


def create_session(user_id:int) -> str:
    # SECURE: the session id is random so it can't be guessed or forged
    now = time.monotonic()
    for token in [t for t, s in sessions.items() if expired(s, now)]:
        del sessions[token]
    token = secrets.token_urlsafe(32)
    sessions[token] = {"user_id": None, "last_activity": now, "created_at": now}
    return token

def destroy_session(token: str | None) -> None:
    # SECURE: remove the session from the server side store
    if token:
        sessions.pop(token, None)

def expired(session: dict, now: float) -> bool:
    # SECURE: check if the session has expired based on idle and absolute timeouts
    if now - session["last_activity"] > IDLE_TIMEOUT or now - session["created_at"] > ABSOLUTE_TIMEOUT:
        return True
    return False

def get_current_user(request: Request, db: Session = Depends(get_db)):
    # Returns the logged in user (or None if not logged in)
    # SECURE: the cookie only holds a random session id and the user id is looked up on the server
    token = request.cookies.get(SESSION_COOKIE)
    session = sessions.get(token) if token else None
    if session is None:
        return None
    now = time.monotonic()
    if _expired(session, now):
        destroy_session(token)
        return None
    session["last_seen"] = now
    # The user (and role) is read from the database on every request
    return db.get(models.User, session["user_id"])
        

def require_login(user=Depends(get_current_user)):
    # For routes that need the user to be logged in (if not redirects to log in)
    if user is None:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user
