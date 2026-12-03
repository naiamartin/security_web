from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict

from .models import Role

class UserBase(BaseModel):
    username: str
    email: str

class UserCreate(UserBase):
    password: str

class UserOut(UserBase):
    id: int
    role: Role
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

class UserLeak(UserOut):  # For the api/users endpoint
    password: str


class TaskBase(BaseModel):
    title: str
    description: str = ""

class TaskCreate(TaskBase):
    pass

class TaskUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None

class TaskOut(TaskBase):
    id: int
    user_id: int
    completed: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)