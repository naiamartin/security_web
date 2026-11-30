from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import models
from .database import engine

BASE_DIR = Path(__file__).resolve().parents[1]

models.Base.metadata.create_all(bind=engine)

app = FastAPI(title="Security Web")
app.mount("/static", StaticFiles(directory=BASE_DIR / "frontend" / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "frontend" / "templates")


@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"title": "To-Do"},
    )


@app.get("/health")
def health():
    return {"status": "ok"}
