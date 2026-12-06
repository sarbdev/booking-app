"""
main.py: the booking app's backend (FastAPI + PostgreSQL).

Sections:
  1. Setup (imports, settings, database connection)
  2. Request models (what each endpoint accepts)
  3. Login and security helpers
  4. Accounts: sign up, log in
  5. Services (public list, owner add / edit / delete)
  6. Working hours (owner) and free slots (public)
  7. Bookings: create, list, cancel
  8. Email, home page redirect, static files

Golden rule: the server enforces EVERY rule. The web page only decides what to show.

Security in this file (search for these words to find them):
  - passwords are hashed (bcrypt) and limited to 72 bytes
  - login lock after 5 wrong tries, same timing for unknown emails
  - every request re-checks the user in the database (deleted or demoted users lose access at once)
  - security headers on every response, plus a content policy for the web pages
  - the secret key must be long and random when deployed
  - the /docs page is off unless ENABLE_DOCS=1
"""

# ---------- 1. Setup ----------
import json
import os
import threading
import time
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal
from zoneinfo import ZoneInfo

import bcrypt
import jwt
import psycopg
from dotenv import load_dotenv
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from psycopg.rows import dict_row
from pydantic import BaseModel, EmailStr, Field, field_validator

load_dotenv()   # reads DATABASE_URL etc. from the .env file on your laptop
DATABASE_URL = os.environ.get("DATABASE_URL")
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-me-dev-only-change-me")
IS_PRODUCTION = bool(os.environ.get("RENDER"))      # Render sets this on its servers
DOCS_ON = os.environ.get("ENABLE_DOCS") == "1"      # the /docs page is for development only

# Refuse to start live with a weak key: anyone who guesses it could forge logins
if IS_PRODUCTION and (SECRET_KEY.startswith("dev-only") or len(SECRET_KEY) < 32):
    raise RuntimeError("Set a long random SECRET_KEY (32+ characters) in the hosting settings")
SHOP_NAME = os.environ.get("SHOP_NAME", "Shop name")                    # shown in emails
SITE_URL = os.environ.get("SITE_URL", "http://127.0.0.1:8000")          # link inside emails

DAY_ORDER = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]   # matches datetime.weekday()
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
TIME_FORMAT = "%Y-%m-%d %H:%M"
SHOP_TZ = ZoneInfo("Europe/London")   # the shop's clock (the server itself runs on UTC)


def now_local():
    """The current time at the shop, as a plain datetime, to compare with booking times."""
    return datetime.now(SHOP_TZ).replace(tzinfo=None)


def pretty_time(dt):
    """datetime -> "Mon 7 Dec, 10:00" (used in emails)."""
    return f"{DAY_ORDER[dt.weekday()]} {dt.day} {MONTHS[dt.month - 1]}, {dt:%H:%M}"


def get_db():
    """Open a database connection.
    Always use it as `with get_db() as conn:`. The connection is then closed
    automatically, even if an error happens, and changes are rolled back on error."""
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def init_db():
    """On first start (empty database) create the tables from schema.sql."""
    with get_db() as conn:
        exists = conn.execute(
            "SELECT 1 FROM information_schema.tables WHERE table_name = 'users'"
        ).fetchone()
        if not exists:
            schema = os.path.join(os.path.dirname(__file__), "schema.sql")
            with open(schema) as f:
                conn.execute(f.read())
            conn.commit()


@asynccontextmanager
async def lifespan(app):
    init_db()   # runs once when the server starts
    yield


bearer = HTTPBearer()
app = FastAPI(
    lifespan=lifespan,
    docs_url="/docs" if DOCS_ON else None,
    redoc_url=None,
    openapi_url="/openapi.json" if DOCS_ON else None,
)

# What the web pages are allowed to load: only our own files, plus Google Fonts.
# 'unsafe-inline' for scripts is needed because the buttons use onclick="..." in the HTML.
CONTENT_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Add protective headers to every response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"        # browsers must not guess file types
    response.headers["X-Frame-Options"] = "DENY"                  # nobody can embed the site in a frame
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.headers.get("x-forwarded-proto") == "https":       # Render tells us the visitor used HTTPS
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/app"):
        response.headers["Content-Security-Policy"] = CONTENT_POLICY
    return response


# ---------- 2. Request models (FastAPI checks incoming data against these) ----------
class LoginRequest(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=1000)


class RegisterRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    email: EmailStr
    password: str = Field(min_length=8)
    role: Literal["customer", "owner"]

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Name can't be blank")
        return value

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, value):
        # bcrypt can only handle 72 bytes. Longer passwords used to crash the server.
        if len(value.encode()) > 72:
            raise ValueError("Password must be 72 bytes or fewer")
        return value


class ServiceRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    duration_min: int = Field(gt=0, le=480)
    price: float = Field(ge=0)


class BookingRequest(BaseModel):
    service_id: int
    start_time: str   # "2026-12-07 10:00"


class AvailabilityRequest(BaseModel):
    day_of_week: Literal["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    start_time: str   # "09:00"
    end_time: str     # "17:00"


# ---------- 3. Login and security helpers ----------
FAIL_LIMIT = 5                 # wrong passwords allowed...
FAIL_WINDOW = 15 * 60          # ...within this many seconds
login_failures = {}            # email -> times of recent failures
login_lock = threading.Lock()  # the server handles several requests at once, so guard the dict
DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt())


def too_many_failures(email_key: str) -> bool:
    """True if this email has already failed FAIL_LIMIT times recently."""
    now = time.monotonic()
    with login_lock:
        recent = [t for t in login_failures.get(email_key, []) if now - t < FAIL_WINDOW]
        if recent:
            login_failures[email_key] = recent
        else:
            login_failures.pop(email_key, None)
        return len(recent) >= FAIL_LIMIT


def record_failure(email_key: str):
    with login_lock:
        if len(login_failures) > 10000:   # never let this grow without limit
            login_failures.clear()
        login_failures.setdefault(email_key, []).append(time.monotonic())


def get_current_user(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    """Reads the login token, then checks the user STILL exists and takes the role from the
    database (not from the token). So a deleted or demoted user loses access immediately."""
    try:
        payload = jwt.decode(creds.credentials, SECRET_KEY, algorithms=["HS256"])
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    with get_db() as conn:
        row = conn.execute("SELECT id, role FROM users WHERE id = %s", (user_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return {"id": row["id"], "role": row["role"]}


def require_owner(user: dict):
    """403 unless the logged-in user is a business owner."""
    if user["role"] != "owner":
        raise HTTPException(status_code=403, detail="Only owners can do this")


# ---------- 4. Accounts ----------
@app.get("/owner-signup-open")
def owner_signup_open():
    """The sign-up form uses this to know whether to offer 'Business owner'."""
    with get_db() as conn:
        taken = conn.execute("SELECT 1 FROM users WHERE role = 'owner' LIMIT 1").fetchone()
    return {"open": taken is None}


@app.post("/register", status_code=201)
def register(u: RegisterRequest):
    hashed = bcrypt.hashpw(u.password.encode(), bcrypt.gensalt()).decode()
    with get_db() as conn:
        # Friendly check first. The database index "one_owner" is the real lock.
        if u.role == "owner":
            taken = conn.execute("SELECT 1 FROM users WHERE role = 'owner' LIMIT 1").fetchone()
            if taken:
                raise HTTPException(status_code=403, detail="Owner sign-up is closed")
        try:
            cur = conn.execute(
                "INSERT INTO users (name, email, password_hash, role) "
                "VALUES (%s, %s, %s, %s) RETURNING id",
                (u.name, u.email.lower(), hashed, u.role),
            )
            new_id = cur.fetchone()["id"]
            conn.commit()
        except psycopg.errors.UniqueViolation as e:
            # Two different rules can trigger this: the email rule or the one-owner rule
            if e.diag.constraint_name == "one_owner":
                raise HTTPException(status_code=403, detail="Owner sign-up is closed")
            raise HTTPException(status_code=409, detail="Email already registered")
    return {"id": new_id, "name": u.name, "email": u.email.lower(), "role": u.role}


@app.post("/login")
def login(creds: LoginRequest):
    email_key = creds.email.strip().lower()
    if too_many_failures(email_key):
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 15 minutes.")

    with get_db() as conn:
        user = conn.execute(
            "SELECT id, name, password_hash, role FROM users WHERE lower(email) = %s",
            (email_key,),
        ).fetchone()

    # Always run bcrypt, even for an unknown email, so the response time doesn't reveal
    # which emails have accounts. Passwords over 72 bytes can never match anything.
    password = creds.password.encode()
    hash_to_check = user["password_hash"].encode() if user else DUMMY_HASH
    password_ok = len(password) <= 72 and bcrypt.checkpw(password, hash_to_check)

    # Same error for "no such email" and "wrong password"
    if user is None or not password_ok:
        record_failure(email_key)
        raise HTTPException(status_code=401, detail="Invalid email or password")

    with login_lock:
        login_failures.pop(email_key, None)   # a correct login clears the failures

    payload = {
        "sub": str(user["id"]),
        "role": user["role"],
        "exp": datetime.now(timezone.utc) + timedelta(hours=1),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer", "role": user["role"], "name": user["name"]}


# ---------- 5. Services ----------
@app.get("/services")
def list_services():
    with get_db() as conn:
        return conn.execute(
            "SELECT id, name, duration_min, price FROM services ORDER BY id"
        ).fetchall()


@app.post("/services", status_code=201)
def create_service(s: ServiceRequest, user: dict = Depends(get_current_user)):
    require_owner(user)
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO services (name, duration_min, price, owner_id) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (s.name.strip(), s.duration_min, s.price, user["id"]),
        )
        new_id = cur.fetchone()["id"]
        conn.commit()
    return {"id": new_id, "name": s.name.strip()}


@app.put("/services/{service_id}")
def update_service(service_id: int, s: ServiceRequest, user: dict = Depends(get_current_user)):
    require_owner(user)
    with get_db() as conn:
        # "AND owner_id = ..." means an owner can only change their own services
        row = conn.execute(
            "UPDATE services SET name = %s, duration_min = %s, price = %s "
            "WHERE id = %s AND owner_id = %s RETURNING id",
            (s.name.strip(), s.duration_min, s.price, service_id, user["id"]),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Service not found")
        conn.commit()
    return {"id": service_id}


@app.delete("/services/{service_id}")
def delete_service(service_id: int, user: dict = Depends(get_current_user)):
    require_owner(user)
    with get_db() as conn:
        mine = conn.execute(
            "SELECT 1 FROM services WHERE id = %s AND owner_id = %s", (service_id, user["id"])
        ).fetchone()
        if mine is None:
            raise HTTPException(status_code=404, detail="Service not found")
        used = conn.execute(
            "SELECT 1 FROM bookings WHERE service_id = %s LIMIT 1", (service_id,)
        ).fetchone()
        if used:
            # Deleting would erase booking history, so we refuse
            raise HTTPException(status_code=409, detail="This service has bookings, so it can't be deleted")
        conn.execute("DELETE FROM services WHERE id = %s", (service_id,))
        conn.commit()
    return {"deleted": service_id}


# ---------- 6. Working hours and free slots ----------
@app.get("/availability")
def my_availability(user: dict = Depends(get_current_user)):
    require_owner(user)
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, day_of_week, start_time, end_time FROM availability WHERE owner_id = %s",
            (user["id"],),
        ).fetchall()
    rows.sort(key=lambda r: (DAY_ORDER.index(r["day_of_week"]), r["start_time"]))   # Mon first
    return rows


@app.post("/availability", status_code=201)
def set_availability(a: AvailabilityRequest, user: dict = Depends(get_current_user)):
    require_owner(user)
    try:
        start = datetime.strptime(a.start_time, "%H:%M")
        end = datetime.strptime(a.end_time, "%H:%M")
    except ValueError:
        raise HTTPException(status_code=422, detail="Use HH:MM format")
    if start >= end:
        raise HTTPException(status_code=422, detail="Start must be before end")

    # Save the cleaned-up form ("9:00" becomes "09:00") so text comparisons stay reliable
    start_text, end_text = start.strftime("%H:%M"), end.strftime("%H:%M")

    with get_db() as conn:
        # Two blocks on the same day must not overlap, or slots would be listed twice
        clash = conn.execute(
            "SELECT 1 FROM availability "
            "WHERE owner_id = %s AND day_of_week = %s AND start_time < %s AND end_time > %s",
            (user["id"], a.day_of_week, end_text, start_text),
        ).fetchone()
        if clash:
            raise HTTPException(status_code=409, detail="Those hours overlap hours you already set for that day")
        cur = conn.execute(
            "INSERT INTO availability (day_of_week, start_time, end_time, owner_id) "
            "VALUES (%s, %s, %s, %s) RETURNING id",
            (a.day_of_week, start_text, end_text, user["id"]),
        )
        new_id = cur.fetchone()["id"]
        conn.commit()
    return {"id": new_id}


@app.delete("/availability/{availability_id}")
def delete_availability(availability_id: int, user: dict = Depends(get_current_user)):
    require_owner(user)
    with get_db() as conn:
        row = conn.execute(
            "DELETE FROM availability WHERE id = %s AND owner_id = %s RETURNING id",
            (availability_id, user["id"]),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Hours not found")
        conn.commit()
    return {"deleted": availability_id}


@app.get("/services/{service_id}/slots")
def get_slots(service_id: int, date: str):
    """Public: every slot on a day, each marked available or not."""
    try:
        day = datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=422, detail="Use YYYY-MM-DD")
    day_name = DAY_ORDER[day.weekday()]

    with get_db() as conn:
        service = conn.execute(
            "SELECT duration_min, owner_id FROM services WHERE id = %s", (service_id,)
        ).fetchone()
        if service is None:
            raise HTTPException(status_code=404, detail="Service not found")
        hours = conn.execute(
            "SELECT start_time, end_time FROM availability "
            "WHERE owner_id = %s AND day_of_week = %s ORDER BY start_time",
            (service["owner_id"], day_name),
        ).fetchall()
        taken = conn.execute(
            "SELECT bookings.start_time, bookings.end_time FROM bookings "
            "JOIN services ON bookings.service_id = services.id "
            "WHERE services.owner_id = %s AND bookings.status = 'confirmed' "
            "AND bookings.start_time LIKE %s",
            (service["owner_id"], date + "%"),
        ).fetchall()

    step = timedelta(minutes=service["duration_min"])
    slots = []
    for h in hours:
        cur = datetime.strptime(f"{date} {h['start_time']}", TIME_FORMAT)
        closing = datetime.strptime(f"{date} {h['end_time']}", TIME_FORMAT)
        while cur + step <= closing:
            s = cur.strftime(TIME_FORMAT)
            e = (cur + step).strftime(TIME_FORMAT)
            free = not any(s < t["end_time"] and e > t["start_time"] for t in taken)
            slots.append({"start_time": s, "end_time": e, "available": free})
            cur += step
    return slots


# ---------- 7. Bookings ----------
@app.post("/bookings", status_code=201)
def create_booking(b: BookingRequest, background: BackgroundTasks, user: dict = Depends(get_current_user)):
    if user["role"] != "customer":
        raise HTTPException(status_code=403, detail="Only customers can book")

    try:
        start = datetime.strptime(b.start_time, TIME_FORMAT)
    except ValueError:
        raise HTTPException(status_code=422, detail="Use YYYY-MM-DD HH:MM")
    if start <= now_local():
        raise HTTPException(status_code=400, detail="Can't book a time in the past")

    with get_db() as conn:
        service = conn.execute(
            "SELECT name, duration_min, owner_id FROM services WHERE id = %s", (b.service_id,)
        ).fetchone()
        if service is None:
            raise HTTPException(status_code=404, detail="Service not found")

        end = start + timedelta(minutes=service["duration_min"])
        start_text, end_text = start.strftime(TIME_FORMAT), end.strftime(TIME_FORMAT)
        if end.date() != start.date():
            raise HTTPException(status_code=400, detail="Booking must end the same day")

        # The booking must fit inside one block of the owner's working hours
        in_hours = conn.execute(
            "SELECT 1 FROM availability "
            "WHERE owner_id = %s AND day_of_week = %s AND start_time <= %s AND end_time >= %s",
            (service["owner_id"], DAY_ORDER[start.weekday()],
             start.strftime("%H:%M"), end.strftime("%H:%M")),
        ).fetchone()
        if not in_hours:
            raise HTTPException(status_code=400, detail="Outside working hours")

        # Bookings for the same owner queue up here (the lock lasts until this transaction ends).
        # Without it, two people tapping the same time at the same instant could both get it.
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (service["owner_id"],))

        # The overlap rule: new start < existing end AND new end > existing start
        conflict = conn.execute(
            "SELECT bookings.id FROM bookings "
            "JOIN services ON bookings.service_id = services.id "
            "WHERE services.owner_id = %s AND bookings.status = 'confirmed' "
            "AND %s < bookings.end_time AND %s > bookings.start_time",
            (service["owner_id"], start_text, end_text),
        ).fetchone()
        if conflict:
            raise HTTPException(status_code=409, detail="Time slot already booked")

        cur = conn.execute(
            "INSERT INTO bookings (customer_id, service_id, start_time, end_time, status) "
            "VALUES (%s, %s, %s, %s, 'confirmed') RETURNING id",
            (user["id"], b.service_id, start_text, end_text),
        )
        new_id = cur.fetchone()["id"]
        conn.commit()
        customer = conn.execute("SELECT name, email FROM users WHERE id = %s", (user["id"],)).fetchone()
        owner = conn.execute("SELECT email FROM users WHERE id = %s", (service["owner_id"],)).fetchone()

    # Emails go out after the response is sent, so the customer never waits for them
    when = pretty_time(start)
    background.add_task(
        send_email, customer["email"], "Booking confirmed",
        f"Hi {customer['name']},\n\nYou're booked in for {service['name']} on {when}.\n\n"
        f"To see or cancel your bookings, log in at {SITE_URL}/app/\n\nSee you soon,\n{SHOP_NAME}",
    )
    background.add_task(
        send_email, owner["email"], f"New booking: {customer['name']}, {when}",
        f"{customer['name']} booked {service['name']} for {when}.",
    )
    return {"id": new_id, "end_time": end_text}


@app.get("/bookings")
def my_bookings(user: dict = Depends(get_current_user)):
    """Customers get their own bookings. Owners get every booking for their services."""
    with get_db() as conn:
        if user["role"] == "customer":
            return conn.execute(
                "SELECT bookings.id, services.name AS service, "
                "bookings.start_time, bookings.end_time, bookings.status "
                "FROM bookings JOIN services ON bookings.service_id = services.id "
                "WHERE bookings.customer_id = %s ORDER BY bookings.start_time",
                (user["id"],),
            ).fetchall()
        return conn.execute(
            "SELECT bookings.id, users.name AS customer, services.name AS service, "
            "bookings.start_time, bookings.end_time, bookings.status "
            "FROM bookings "
            "JOIN services ON bookings.service_id = services.id "
            "JOIN users ON bookings.customer_id = users.id "
            "WHERE services.owner_id = %s ORDER BY bookings.start_time",
            (user["id"],),
        ).fetchall()


@app.patch("/bookings/{booking_id}/cancel")
def cancel_booking(booking_id: int, background: BackgroundTasks, user: dict = Depends(get_current_user)):
    """A customer can cancel their own booking. The shop owner can cancel bookings in their shop."""
    with get_db() as conn:
        booking = conn.execute(
            "SELECT bookings.customer_id, bookings.status, bookings.start_time, services.owner_id, "
            "services.name AS service, customer.name AS customer_name, "
            "customer.email AS customer_email, owner.email AS owner_email "
            "FROM bookings "
            "JOIN services ON bookings.service_id = services.id "
            "JOIN users AS customer ON bookings.customer_id = customer.id "
            "JOIN users AS owner ON services.owner_id = owner.id "
            "WHERE bookings.id = %s",
            (booking_id,),
        ).fetchone()
        if booking is None:
            raise HTTPException(status_code=404, detail="Booking not found")

        is_the_customer = booking["customer_id"] == user["id"]
        is_the_shop_owner = user["role"] == "owner" and booking["owner_id"] == user["id"]
        if not (is_the_customer or is_the_shop_owner):
            raise HTTPException(status_code=403, detail="Not your booking")
        if booking["status"] == "cancelled":
            raise HTTPException(status_code=409, detail="Already cancelled")

        conn.execute("UPDATE bookings SET status = 'cancelled' WHERE id = %s", (booking_id,))
        conn.commit()

    # Tell the OTHER side: the customer if the shop cancelled, the owner if the customer did
    when = pretty_time(datetime.strptime(booking["start_time"], TIME_FORMAT))
    if is_the_shop_owner:
        background.add_task(
            send_email, booking["customer_email"], "Your booking was cancelled",
            f"Hi {booking['customer_name']},\n\nSorry, your {booking['service']} booking on {when} "
            f"was cancelled by the shop. You can book another time at {SITE_URL}/app/\n\n{SHOP_NAME}",
        )
    else:
        background.add_task(
            send_email, booking["owner_email"], f"Booking cancelled: {booking['customer_name']}, {when}",
            f"{booking['customer_name']} cancelled their {booking['service']} booking for {when}.",
        )
    return {"id": booking_id, "status": "cancelled"}


# ---------- 8. Email, home page, static files ----------
def send_email(to: str, subject: str, body: str):
    """Send one plain-text email through Brevo's free HTTPS API.

    Needs two environment variables: BREVO_API_KEY and EMAIL_FROM (an address you
    verified in Brevo). Without them it just prints the email, which is what you
    want on your laptop. It never raises an error: a failed email must never
    break a booking, so problems are only printed to the log.
    Brevo's API uses HTTPS (port 443), which Render allows. SMTP ports are blocked.
    """
    api_key = os.environ.get("BREVO_API_KEY")
    sender = os.environ.get("EMAIL_FROM")
    if not api_key or not sender:
        print(f"[email not sent] To: {to} | {subject}\n{body}")
        return

    payload = {
        "sender": {"name": SHOP_NAME, "email": sender},
        "to": [{"email": to}],
        "subject": subject,
        "textContent": body,
    }
    request = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode(),
        headers={"api-key": api_key, "content-type": "application/json", "accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            response.read()
    except urllib.error.HTTPError as e:
        print(f"[email failed] To: {to} | {subject} | Brevo said {e.code}: {e.read()[:200]}")
    except (urllib.error.URLError, TimeoutError) as e:
        print(f"[email failed] To: {to} | {subject} | {e}")


@app.get("/", include_in_schema=False)
def home():
    return RedirectResponse("/app/")


# Must stay last: serves the web pages from the static folder at /app/
app.mount("/app", StaticFiles(directory="static", html=True), name="static")