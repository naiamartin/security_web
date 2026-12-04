from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from .models import Role

class UserBase(BaseModel):
    username: str
    email: str

class UserCreate(UserBase):
    username: str = Field(min_length=1, max_length=255)
    email: str = Field(min_length=3, max_length=255, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
    password: str = Field(min_length=12, max_length=128)


class UserLogin(BaseModel):
    username: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=128)

class UserOut(UserBase):
    id: int
    role: Role
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

class TaskBase(BaseModel):
    title: str
    description: str = ""

class TaskCreate(TaskBase):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)

class TaskUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=5000)
    completed: Optional[bool] = None

class TaskOut(TaskBase):
    id: int
    user_id: int
    completed: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)