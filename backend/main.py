import uuid
from pathlib import Path
import logging
import secrets
from typing import TypeVar

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ValidationError
from sqlalchemy import or_
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from . import auth, models, security_log
from .database import engine, get_db
from .models import EventType
from .schemes import TaskCreate, UserCreate, UserLogin
from .security_log import clean, log_event

FormModel = TypeVar("FormModel", bound=BaseModel)

BASE_DIR = Path(__file__).resolve().parents[1]

security_log.setup_logging()
logger = logging.getLogger("todo")

# Only creates non-existing tables
models.Base.metadata.create_all(bind=engine)

# SECURE: no auto-generated API docs 
async def verify_csrf(request: Request) -> None:
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return

    session_token = request.cookies.get(auth.SESSION_COOKIE)
    expected = auth.get_csrf_token(session_token)
    form = await request.form()
    submitted = form.get("csrf_token")
    if expected is None or not isinstance(submitted, str) or not secrets.compare_digest(expected, submitted):
        log_event(
            EventType.CSRF_REJECTED,
            f"{request.method} {clean(request.url.path)} invalid CSRF token",
            user_id=auth.session_user_id(session_token),
            request=request,
            level=logging.WARNING,
        )
        raise HTTPException(status_code=403)


app = FastAPI(
    title="Security Web",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    dependencies=[Depends(verify_csrf)],
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "frontend" / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "frontend" / "templates")


def set_security_headers(response: Response) -> None:
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'self';"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if auth.COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    # OWASP Secure Headers Project
    response = await call_next(request)
    set_security_headers(response)
    return response


# HELPERS
def redirect(url: str) -> RedirectResponse:
    # 303 so the browser turns a POST into a GET after the redirect
    return RedirectResponse(url, status_code=303)

def render(request: Request, name: str, status_code: int = 200, **context):
    session_token = request.cookies.get(auth.SESSION_COOKIE)
    csrf_token = auth.get_csrf_token(session_token)
    create_session_cookie = csrf_token is None
    if create_session_cookie:
        session_token = auth.create_session(None)
        csrf_token = auth.get_csrf_token(session_token)

    response = templates.TemplateResponse(
        request=request,
        name=name,
        context={**context, "csrf_token": csrf_token},
        status_code=status_code,
    )
    if create_session_cookie:
        response.set_cookie(
            auth.SESSION_COOKIE,
            session_token,
            max_age=auth.ABSOLUTE_TIMEOUT,
            **auth.COOKIE_OPTIONS,
        )
    return response


def validate_form(
    schema: type[FormModel],
    values: dict[str, str],
    request: Request,
    user_id: int | None = None,
) -> FormModel | None:
    try:
        return schema.model_validate(values)
    except ValidationError as exc:
        fields = ", ".join(
            f"{'.'.join(map(str, error['loc']))}:{error['type']}" for error in exc.errors()
        )
        log_event(
            EventType.INPUT_REJECTED,
            f"{request.method} {clean(request.url.path)} invalid fields: {clean(fields, 200)}",
            user_id=user_id,
            request=request,
            level=logging.WARNING,
        )
        return None

def tasks_for(db: Session, user: models.User, q: str):
    # Returns the tasks for a user (optionally filtered by a search query)
    # SECURE: ORM query so that the search is sent as a bound parameter without
    # being part of the query directly (autoescape prevents LIKE or %s and _s)
    query = db.query(models.Task).filter(models.Task.title.contains(q, autoescape=True))
    # SECURE: the ownership filter is added by the server, ensuring user only sees their tasks
    if user.role != models.Role.ADMIN:
        query = query.filter(models.Task.user_id == user.id)
    return query.order_by(models.Task.created_at.desc()).all()

def get_own_task(request: Request, db: Session, user: models.User, task_id: int) -> models.Task:
    # Owner or admin only. Same 404 for "does not exist" and "not yours" so ids cannot be enumerated
    # but the forbidden attempt is recorded in logs
    task = db.get(models.Task, task_id)
    if task is not None and task.user_id != user.id and user.role != models.Role.ADMIN:
        log_event(EventType.UNAUTHORIZED_ACCESS,
                  f"{request.method} {clean(request.url.path)} on a task owned by another user",
                  user_id=user.id, request=request, level=logging.WARNING)
        task = None
    if task is None:
        raise HTTPException(status_code=404)
    return task


# ERROR HANDLING (OWASP Error Handling Cheat Sheet): the user sees a generic page,
# the detail goes to the server-side log with a reference id
ERROR_MESSAGES = {
    400: "The request could not be processed.",
    403: "You are not allowed to do that.",
    404: "Page not found.",
    405: "That action is not supported.",
}


def error_page(request: Request, status_code: int, error_id: str | None = None):
    message = ERROR_MESSAGES.get(status_code, "Something went wrong on our side.")
    return render(request, "error.html", status_code, status=status_code, message=message, error_id=error_id)


@app.exception_handler(auth.NotAuthenticated)
def not_authenticated_handler(request: Request, exc: auth.NotAuthenticated):
    return redirect("/login")


@app.exception_handler(StarletteHTTPException)
def http_error_handler(request: Request, exc: StarletteHTTPException):
    # details of the error are logged but not shown to the user
    return error_page(request, exc.status_code)


@app.exception_handler(RequestValidationError)
def validation_error_handler(request: Request, exc: RequestValidationError):
    # Only the field name and error type are logged, never the submitted value
    fields = ", ".join(f"{'.'.join(map(str, e['loc']))}:{e['type']}" for e in exc.errors())
    log_event(EventType.INPUT_REJECTED, f"{request.method} {clean(request.url.path)} invalid fields: {clean(fields, 200)}",
              user_id=auth.session_user_id(request.cookies.get(auth.SESSION_COOKIE)), request=request,
              level=logging.WARNING)
    return error_page(request, 400)


@app.exception_handler(Exception)
def unhandled_error_handler(request: Request, exc: Exception):
    error_id = uuid.uuid4().hex[:8]
    # Full stack trace only in the server log. The SecurityLog row gets the type, never the full message
    # (database errors contain SQL text and user data)
    logger.error("Unhandled error %s on %s %s", error_id, request.method, clean(request.url.path), exc_info=exc)
    log_event(EventType.SERVER_ERROR, f"error_id={error_id} {request.method} {clean(request.url.path)} {type(exc).__name__}",
              user_id=auth.session_user_id(request.cookies.get(auth.SESSION_COOKIE)), request=request,
              level=logging.ERROR)
    response = error_page(request, 500, error_id)
    set_security_headers(response)
    return response


# REGISTER (UC-1)
@app.get("/")
def home():
    return redirect("/dashboard")


@app.get("/register")
def register_form(request: Request):
    return render(request, "register.html")


@app.post("/register")
def register_submit(
    request: Request,
    username: str = Form(""),
    email: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    form = validate_form(
        UserCreate,
        {"username": username, "email": email, "password": password},
        request,
    )
    if form is None:
        return render(request, "register.html", 400, error="Please check the submitted fields.")

    username, email, password = form.username, form.email, form.password
    if not (username.strip() and email.strip() and password):
        log_event(EventType.INPUT_REJECTED, "registration rejected: empty field", request=request, level=logging.WARNING)
        return render(request, "register.html", 400, error="All fields are required.")

    exists = (
        db.query(models.User)
        .filter(or_(models.User.username == username, models.User.email == email))
        .first()
    )
    if exists:
        # Generic message: does not say which of the two already exists
        log_event(EventType.INPUT_REJECTED, "registration rejected: duplicate account", request=request, level=logging.WARNING)
        return render(request, "register.html", 400, error="Could not create the account.")

    # SECURE: the password is hashed with Argon2id before being stored in the database
    user = models.User(username=username, email=email, password=auth.hash_password(password))
    db.add(user)
    db.commit()
    # SECURE: no password logged, only the user_id
    log_event(EventType.REGISTER_SUCCESS, "new account created", user_id=user.id, request=request)
    return redirect("/login")


# LOGIN (UC-2)
@app.get("/login")
def login_form(request: Request):
    return render(request, "login.html")


@app.post("/login")
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    form = validate_form(UserLogin, {"username": username, "password": password}, request)
    if form is None:
        return render(request, "login.html", 400, error="Please check the submitted fields.")
    username, password = form.username, form.password

    # SECURE: parameterized lookup by username only with a parameterized query
    user = db.query(models.User).filter(models.User.username == username).first()
    # SECURE: a hash is always verified (dummy one for unknown users) so timing does not reveal valid usernames
    password_check = auth.verify_password(user.password if user else auth.DUMMY_PASSWORD, password)
    if user is None or not password_check:
        attempts = None
        if user is not None:
            user.failed_attempts += 1
            db.commit()
            attempts = user.failed_attempts
        too_many = attempts is not None and attempts >= security_log.BRUTE_FORCE_THRESHOLD
        # Attempted username is logged (cleaned + capped), the password never is
        log_event(EventType.LOGIN_FAILED,
                  f"username={clean(username, 50)}" + (f" consecutive_failures={attempts}" if attempts else "")
                  + (" POSSIBLE BRUTE FORCE" if too_many else ""),
                  user_id=user.id if user else None, request=request,
                  level=logging.WARNING if too_many else logging.INFO)
        # SECURE: generic message to avoid user enumeration
        return render(request, "login.html", 401, error="Invalid username or password.")
    
    if user.failed_attempts:
        user.failed_attempts = 0
        db.commit()
    log_event(EventType.LOGIN_SUCCESS, "login ok", user_id=user.id, request=request)
    # SECURE: a new session id is created (destroying the old one as well)
    auth.destroy_session(request.cookies.get(auth.SESSION_COOKIE))
    token = auth.create_session(user.id)

    response = redirect("/dashboard#Welcome")
    # SECURE: the cookie only holds the random session id
    response.set_cookie(auth.SESSION_COOKIE, token, max_age=auth.ABSOLUTE_TIMEOUT, **auth.COOKIE_OPTIONS)
    return response


# LOGOUT (UC-7)
@app.post("/logout")
def logout(request: Request):
    token = request.cookies.get(auth.SESSION_COOKIE)
    user_id = auth.session_user_id(token)
    # SECURE: the session is destroyed on the server, deleting the cookie
    auth.destroy_session(token)
    if user_id is not None:
        log_event(EventType.LOGOUT, "logout", user_id=user_id, request=request)
    response = redirect("/login")
    response.delete_cookie(auth.SESSION_COOKIE, **auth.COOKIE_OPTIONS)
    return response


# VIEW (UC-8) and SEARCH (UC-5)
@app.get("/dashboard")
def dashboard(
    request: Request,
    q: str = Query(default="", max_length=500),
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    # SECURE: no try/except that prints the database error and anything unexpected reaches unhandled_error_handler
    tasks = tasks_for(db, user, q)
    return render(request, "dashboard.html", user=user, q=q, tasks=tasks)


@app.get("/search")
def search_task(
    request: Request,
    q: str = Query(default="", max_length=500),
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    return render(request, "search.html", user=user, q=q, tasks=tasks_for(db, user, q))


# NEW TASK PAGE (UC-3)
@app.get("/tasks/new")
def new_task_form(request: Request, user: models.User = Depends(auth.require_login)):
    return render(request, "create.html", user=user)


# TASK DETAILS (UC-8)
@app.get("/tasks/{task_id}")
def task_details(
    request: Request,
    task_id: int,
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(request, db, user, task_id)
    return render(request, "details.html", user=user, task=task)


# COMPLETE / UNCOMPLETE TASK (UC-4)
@app.post("/tasks/{task_id}/complete")
def complete_task(
    request: Request,
    task_id: int,
    completed: bool = Form(False),
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(request, db, user, task_id)
    task.completed = completed
    db.commit()
    log_event(EventType.TASK_UPDATED, f"task_id={task_id} completed={completed}", user_id=user.id, request=request)
    return redirect("/dashboard")


# CREATE (UC-3)
@app.post("/tasks")
def create_task(
    request: Request,
    title: str = Form(""),
    description: str = Form(""),
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    form = validate_form(
        TaskCreate,
        {"title": title, "description": description},
        request,
        user.id,
    )
    if form is None:
        return render(request, "create.html", 400, user=user, error="Please check the submitted fields.")
    title, description = form.title, form.description

    if not title.strip():
        log_event(EventType.INPUT_REJECTED, "create task rejected: empty title", user_id=user.id, request=request,
                  level=logging.WARNING)
        return render(request, "create.html", 400, user=user, error="Title is required.")
    # user_id comes from the session, never from the form
    task = models.Task(user_id=user.id, title=title, description=description)
    db.add(task)
    db.commit()
    # SECURE: only the id is logged, never the user's text
    log_event(EventType.TASK_CREATED, f"task_id={task.id}", user_id=user.id, request=request)
    return redirect(f"/tasks/{task.id}")


# EDIT (UC-4)
@app.get("/tasks/{task_id}/edit")
def edit_form(
    request: Request,
    task_id: int,
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(request, db, user, task_id)
    return render(request, "edit.html", user=user, task=task)


@app.post("/tasks/{task_id}/edit")
def edit_submit(
    request: Request,
    task_id: int,
    title: str = Form(""),
    description: str = Form(""),
    completed: bool = Form(False),  # unchecked checkboxes are not sent, so False
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(request, db, user, task_id)
    form = validate_form(
        TaskCreate,
        {"title": title, "description": description},
        request,
        user.id,
    )
    if form is None:
        return render(
            request,
            "edit.html",
            400,
            user=user,
            task=task,
            error="Please check the submitted fields.",
        )
    title, description = form.title, form.description

    if not title.strip():
        log_event(EventType.INPUT_REJECTED, f"edit task_id={task_id} rejected: empty title", user_id=user.id,
                  request=request, level=logging.WARNING)
        return render(request, "edit.html", 400, user=user, task=task, error="Title is required.")
    task.title = title
    task.description = description
    task.completed = completed
    db.commit()
    log_event(EventType.TASK_UPDATED, f"task_id={task_id}", user_id=user.id, request=request)
    return redirect(f"/tasks/{task_id}")


# DELETE (UC-6)
@app.post("/tasks/{task_id}/delete")
def delete_task(
    request: Request,
    task_id: int,
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    # Owner may delete their own task, an admin may delete any task
    task = get_own_task(request, db, user, task_id)
    owner_id = task.user_id
    db.delete(task)
    db.commit()
    if owner_id != user.id:
        log_event(EventType.ADMIN_DELETE, f"admin deleted task_id={task_id} owned by user_id={owner_id}",
                  user_id=user.id, request=request, level=logging.WARNING)
    else:
        log_event(EventType.TASK_DELETED, f"task_id={task_id}", user_id=user.id, request=request)
    return redirect("/dashboard")


@app.get("/health")
def health():
    return {"status": "ok"}