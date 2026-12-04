import enum
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from .database import Base


class Role(str, enum.Enum):
    USER = "user"
    ADMIN = "admin"


class EventType(str, enum.Enum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILED = "LOGIN_FAILED"
    LOGOUT = "LOGOUT"
    REGISTER_SUCCESS = "REGISTER_SUCCESS"
    TASK_CREATED = "TASK_CREATED"
    TASK_UPDATED = "TASK_UPDATED"
    TASK_DELETED = "TASK_DELETED"
    INPUT_REJECTED = "INPUT_REJECTED"
    CSRF_REJECTED = "CSRF_REJECTED"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
    ADMIN_DELETE = "ADMIN_DELETE"
    SERVER_ERROR = "SERVER_ERROR"


class User(Base):
    __tablename__ = "user"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False)
    username = Column(String(255), unique=True, nullable=False)
    # SECURE: The password is stored as a hash, not plaintext
    password = Column(String(255), nullable=False)
    role = Column(Enum(Role), default=Role.USER, nullable=False)
    failed_attempts = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    tasks = relationship("Task", back_populates="owner", cascade="all, delete-orphan")
    logs = relationship("SecurityLog", back_populates="user")


class Task(Base):
    __tablename__ = "task"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("user.id"), nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, default="", nullable=False)  # diff: Text = unbounded / String = length hint
    completed = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    owner = relationship("User", back_populates="tasks")


class SecurityLog(Base):
    __tablename__ = "security_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    # nullable because failed logins for unknown usernames have no user 
    user_id = Column(Integer, ForeignKey("user.id"), nullable=True)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    event_type = Column(Enum(EventType), nullable=False)
    details = Column(String(500), nullable=False)

    user = relationship("User", back_populates="logs")
