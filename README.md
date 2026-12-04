# To-Do Web App - Secure Branch

A simple To-Do app built with Python, FastAPI and SQLite3. Users can register, log in and manage their tasks, and an admin can see and delete all of them.

This branch is secure, the vulnerabilities introduced in the Insecure branch have been mitigated. It now has secure logging, password hashing, CSRF protection for state-changing forms, and server-side Pydantic input validation.

## How to run it

```bash
git clone https://github.com/naiamartin/security_web.git
cd security_web
git checkout secure
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python backend.load_data.py
uvicorn backend.main:app --reload
```

Open http://127.0.0.1:8000.

## Run the tests

With the app running, open another terminal in the repository:

```bash
source .venv/bin/activate
playwright install chromium
pytest backend/tests/test_security.py
```

`load_data.py` creates the demo users (all with the password `<name>1234` except for naia (password: securepassword):

- naia (admin)
- amanda
- leire