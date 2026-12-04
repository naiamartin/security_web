# pip install pytest-playwright && playwright install chromium
import os
from playwright.sync_api import Page, expect

BASE = os.getenv("BASE_URL", "http://127.0.0.1:8000")
BRANCH = os.getenv("BRANCH", "secure")          # "secure" | "insecure"
USER, PWD = os.getenv("TUSER", "naia"), os.getenv("TPWD", "securepassword")

def login(page: Page, user, pwd):
    # Normal flow for logging in
    page.goto(f"{BASE}/login")
    page.get_by_label("Username").fill(user)
    page.get_by_label("Password").fill(pwd)
    page.locator("button[type=submit]").click()

def test_sqli_login(page: Page):
    # SQL Injection test for login
    login(page, "' OR 1=1 --", "x")
    if BRANCH == "insecure":
        expect(page).to_have_url(f"{BASE}/dashboard#Welcome")
    else:
        expect(page.get_by_text("Invalid username or password.")).to_be_visible()

def test_reflected_xss(page: Page):
    # Reflected XSS test
    login(page, USER, PWD)
    expect(page).to_have_url(f"{BASE}/dashboard#Welcome")
    dialogs = []
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    page.goto(f"{BASE}/search?q=<script>alert(1)</script>")
    page.wait_for_timeout(500)
    assert (len(dialogs) > 0) == (BRANCH == "insecure")

def test_cookie_httponly(page: Page):
    # Test for HttpOnly flag on session cookie
    login(page, USER, PWD)
    expect(page).to_have_url(f"{BASE}/dashboard#Welcome")
    c = next(c for c in page.context.cookies() if c["name"] == "session")
    assert c["httpOnly"] == (BRANCH == "secure")

def test_api_users_exposed(page: Page):
    # Test for exposure of user data via API
    r = page.request.get(f"{BASE}/api/users")
    assert (r.status == 200) == (BRANCH == "insecure")