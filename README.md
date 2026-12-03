# To-Do Web App - Insecure Branch

A simple To-Do app built with Python, FastAPI and SQLite3. Users can register, log in and manage their tasks, and an admin can see and delete all of them.

This branch is intentionally vulnerable (SQL Injection, XSS and Sensitive Data Exposure) for my Secure Application Programming project. Don't host it. The fixed version is in the `secure` branch.

## How to run it

```bash
git clone https://github.com/naiamartin/security_web.git
cd security_web
git checkout insecure
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python load_data.py
uvicorn backend.main:app --reload
```

Then open http://127.0.0.1:8000

`load_data.py` creates the demo users (all with the password `<name>1234` except for naia (password: securepassword):

- naia (admin)
- amanda
- leire