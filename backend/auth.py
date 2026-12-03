from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from . import models
from .database import get_db

SESSION_COOKIE = "session"

# VULNERABILITY: The password is stored as plaintext

def hash_password(password: str) -> str:
    return password


def verify_password(stored: str, password: str) -> bool:
    # Plain string comparison.
    return stored == password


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
