import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fastapi import Request

from . import models
from .database import SessionLocal

LOG_DIR = Path(__file__).resolve().parents[1] / "logs"
MAX_DETAILS = 500            
BRUTE_FORCE_THRESHOLD = 5    # failed logins that raise a WARNING
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")  # control characters to remove from logs
logger = logging.getLogger("todo.security")

def setup_logging() -> None:
    # SECURE: set up a rotating file handler for security events
    logging.basicConfig(level=logging.INFO)
    if logger.handlers:
        return
    LOG_DIR.mkdir(exist_ok=True)
    handler = RotatingFileHandler(LOG_DIR / "security.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)


def clean(value, limit: int = 100) -> str:
    # SECURE: remove control characters and limit the length of the string
    return CONTROL_CHARS.sub(" ", str(value))[:limit]


def log_event(event_type: models.EventType, details: str, user_id: int | None = None, request: Request | None = None, level: int = logging.INFO) -> None:
    ip = request.client.host if request is not None and request.client else "-"
    details = clean(f"ip={ip} {details}", MAX_DETAILS)
    logger.log(level, "%s user_id=%s %s", event_type.value, user_id, details)
    db = SessionLocal()
    try:
        db.add(models.SecurityLog(user_id=user_id, event_type=event_type, details=details))
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("Could not write the security event to the database")
    finally:
        db.close()