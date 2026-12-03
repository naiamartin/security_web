from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

from . import models
from .database import get_db

SESSION_COOKIE = "session"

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


def get_current_user(request: Request, db: Session = Depends(get_db)):
    # Returns the logged in user (or None if not logged in)
    # VULNERABILITY: Cookie is just the user id which is insecure
    raw = request.cookies.get(SESSION_COOKIE)
    if raw and raw.isdigit():
        return db.get(models.User, int(raw))
    return None


def require_login(user=Depends(get_current_user)):
    # For routes that need the user to be logged in (if not redirects to log in)
    if user is None:
        raise HTTPException(status_code=303, headers={"Location": "/login"})
    return user
