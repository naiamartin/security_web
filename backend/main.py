import logging
from pathlib import Path
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import or_, text
from sqlalchemy.orm import Session

from . import auth, models, schemes
from .database import engine, get_db

BASE_DIR = Path(__file__).resolve().parents[1]

# Logs to stdout
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("todo")

# Only creates non-existing tables
models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="Security Web")
app.mount("/static", StaticFiles(directory=BASE_DIR / "frontend" / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "frontend" / "templates")


# HELPERS
def redirect(url: str) -> RedirectResponse:
    # 303 so the browser turns a POST into a GET after the redirect
    return RedirectResponse(url, status_code=303)

def render(request: Request, name: str, status_code: int = 200, **context):
    # Renders a template with its context and status code
    return templates.TemplateResponse(
        request=request, name=name, context=context, status_code=status_code
    )

def tasks_for(db: Session, user: models.User, q: str):
    # Returns the tasks for a user (optionally filtered by a search query)
    # SECURE: ORM query so that the search is sent as a bound parameter without
    # being part of the query directly (autoescape prevents LIKE or %s and _s)
    query = db.query(models.Task).filter(models.Task.title.contains(q, autoescape=True))
    # SECURE: the ownership filter is added by the server, ensuring user only sees their tasks
    if user.role != models.Role.ADMIN:
        query = query.filter(models.Task.user_id == user.id)
    return query.order_by(models.Task.created_at.desc()).all()

def get_own_task(db: Session, user: models.User, task_id: int) -> models.Task:
    # Returns a task if it belongs to the user (404 if not)
    task = db.get(models.Task, task_id)
    if task is None or (task.user_id != user.id and user.role != models.Role.ADMIN):
        raise HTTPException(status_code=404, detail="Not found")
    return task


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
    # Only checking if its blank
    if not (username.strip() and email.strip() and password):
        return render(request, "register.html", 400, error="All fields are required.")

    exists = (
        db.query(models.User)
        .filter(or_(models.User.username == username, models.User.email == email))
        .first()
    )
    if exists:
        # Generic message: does not say which of the two already exists
        return render(request, "register.html", 400, error="Could not create the account.")

    # SECURE: the password is hashed with Argon2id before being stored in the database
    db.add(models.User(username=username, email=email, password=auth.hash_password(password)))
    db.commit()
    # SECURE: no password logged
    logger.info("New user registered: username=%s", username)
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
    # SECURE: the user is only looked up by username with a parameterized query
    user = (db.query(models.User).filter(models.User.username == username).first())
    # SECURE: the password is verified with a constant-time comparison to avoid timing attacks
    password_check = auth.verify_password(user.password if user else auth.DUMMY_PASSWORD, password)
    if user is None or not password_check:
        logger.info("Failed login attempt for username=%s", username)
        # SECURE: generic message to avoid user enumeration
        return render(request, "login.html", 401, error="Invalid username or password.")
    logger.info("Successful login for username=%s", username)
    # SECURE: a new session id is created (destroying the old one as well)
    auth.destroy_session(request.cookies.get(auth.SESSION_COOKIE))
    token = auth.create_session(user.id)

    # Redirection to the dashboard with welcome URL fragment for the script
    response = redirect("/dashboard#Welcome")

    # SECURE: the cookie only holds the random session id 
    response.set_cookie(auth.SESSION_COOKIE, token, max_age=auth.ABSOLUTE_TIMEOUT, **auth.COOKIE_OPTIONS)
    return response

@app.get("/search")
def search_task(
    request: Request,
    q: str = "",
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):

    rows = tasks_for(db, user, q)
    return templates.TemplateResponse(
        request=request,
        name="search.html",
        context={"user": user, "q": q, "tasks": rows},
    )


# LOGOUT (UC-7)
@app.post("/logout")
def logout(request: Request):
    # SECIRE: the session is destroyed on the server, deleting the cookie
    auth.destroy_session(request.cookies.get(auth.SESSION_COOKIE))
    response = redirect("/login")
    response.delete_cookie(auth.SESSION_COOKIE)
    return response


# VIEW (UC-8) and SEARCH (UC-5)
@app.get("/dashboard")
def dashboard(
    request: Request,
    q: str = "",
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    try:
        tasks = tasks_for(db, user, q)
    except Exception as exc:
        # VULNERABILITY: renders the raw database error including the SQL text (can enable SQL injection)
        return HTMLResponse(f"<h1>Database error</h1><pre>{exc}</pre>", status_code=500)
    return render(request, "dashboard.html", user=user, q=q, tasks=tasks)


# NEW TASK PAGE (UC-3)
@app.get("/tasks/new")
def new_task_form(
    request: Request,
    user: models.User = Depends(auth.require_login),
):
    return render(request, "create.html", user=user)


# TASK DETAILS (UC-8)
@app.get("/tasks/{task_id}")
def task_details(
    request: Request,
    task_id: int,
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(db, user, task_id)
    return render(request, "details.html", user=user, task=task)


# COMPLETE / UNCOMPLETE TASK (UC-4)
@app.post("/tasks/{task_id}/complete")
def complete_task(
    task_id: int,
    completed: bool = Form(False),
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(db, user, task_id)
    task.completed = completed
    db.commit()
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
    if not title.strip():
        return render(request, "create.html", 400, user=user, error="Title is required.")
    # user_id comes from the logged-in user and never from the form
    task = models.Task(user_id=user.id, title=title, description=description)
    db.add(task)
    db.commit()
    return redirect(f"/tasks/{task.id}")


# EDIT (UC-4)
@app.get("/tasks/{task_id}/edit")
def edit_form(
    request: Request,
    task_id: int,
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(db, user, task_id)
    return render(request, "edit.html", user=user, task=task)


@app.post("/tasks/{task_id}/edit")
def edit_submit(
    request: Request,
    task_id: int,
    title: str = Form(""),
    description: str = Form(""),
    completed: bool = Form(False),  # unchecked checkboxes are not sent then False
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = get_own_task(db, user, task_id)
    if not title.strip():
        return render(request, "edit.html", 400, user=user, task=task, error="Title is required.")
    task.title = title
    task.description = description
    task.completed = completed
    db.commit()
    return redirect(f"/tasks/{task.id}")


# DELETE (UC-6)
@app.post("/tasks/{task_id}/delete")
def delete_task(
    task_id: int,
    user: models.User = Depends(auth.require_login),
    db: Session = Depends(get_db),
):
    task = db.get(models.Task, task_id)
    # Owner may delete their own task but an admin may delete any task 
    if task is None or (task.user_id != user.id and user.role != models.Role.ADMIN):
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(task)
    db.commit()
    return redirect("/dashboard")


@app.get("/health")
def health():
    return {"status": "ok"}
