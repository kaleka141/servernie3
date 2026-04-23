import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from database import get_db_connection, init_db
from models import LoginData, TodoCreate, TodoUpdate, User, UserInDB

# ── env ───────────────────────────────────────────────────────────────────────

MODE = os.getenv("MODE", "DEV").upper()
if MODE not in ("DEV", "PROD"):
    raise ValueError(f"Недопустимое значение MODE={MODE!r}. Используйте DEV или PROD.")

DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "secret")
JWT_SECRET = os.getenv("JWT_SECRET", "jwt-secret-key-2024")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 30

# ── app ───────────────────────────────────────────────────────────────────────

if MODE == "PROD":
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
else:
    app = FastAPI(docs_url=None, redoc_url=None)

init_db()

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

security = HTTPBasic()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

fake_users_db: dict[str, UserInDB] = {}
roles_db: dict[str, str] = {}

# ── utils ─────────────────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def create_jwt(data: dict) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_jwt(token: str) -> dict:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_username_from_token(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    token = auth.removeprefix("Bearer ").strip()
    payload = decode_jwt(token)
    return payload.get("sub", "")

# начальные пользователи
_admin_hash = hash_password("adminpass")
fake_users_db["admin"] = UserInDB(username="admin", hashed_password=_admin_hash)
roles_db["admin"] = "admin"

_guest_hash = hash_password("guestpass")
fake_users_db["guest"] = UserInDB(username="guest", hashed_password=_guest_hash)
roles_db["guest"] = "guest"

# ── 6.1 — Basic Auth ─────────────────────────────────────────────────────────

BASIC_USERS = {"admin": "secret123", "user1": "pass1"}

def check_basic_auth(credentials: HTTPBasicCredentials = Depends(security)):
    stored = BASIC_USERS.get(credentials.username)
    ok = stored is not None and secrets.compare_digest(credentials.password, stored)
    if not ok:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

@app.get("/login")
def login_basic(username: str = Depends(check_basic_auth)):
    return {"message": "You got my secret, welcome"}

# ── 6.2 — register + bcrypt login ────────────────────────────────────────────

@app.post("/register")
def register(user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")
    hashed = hash_password(user.password)
    fake_users_db[user.username] = UserInDB(username=user.username, hashed_password=hashed)
    roles_db[user.username] = "user"
    return {"message": f"User {user.username} registered successfully"}

def auth_user(credentials: HTTPBasicCredentials = Depends(security)):
    db_user = fake_users_db.get(credentials.username)
    username_ok = db_user is not None and secrets.compare_digest(
        credentials.username, db_user.username
    )
    password_ok = username_ok and verify_password(credentials.password, db_user.hashed_password)
    if not password_ok:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    return db_user

@app.get("/login/basic")
def login_with_hash(user: UserInDB = Depends(auth_user)):
    return {"message": f"Welcome, {user.username}!"}

# ── 6.3 — docs protection ────────────────────────────────────────────────────

def verify_docs_credentials(credentials: HTTPBasicCredentials = Depends(security)):
    user_ok = secrets.compare_digest(credentials.username, DOCS_USER)
    pass_ok = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=401,
            headers={"WWW-Authenticate": "Basic"},
            detail="Unauthorized",
        )

if MODE == "DEV":
    @app.get("/docs", include_in_schema=False)
    def custom_docs(credentials: HTTPBasicCredentials = Depends(verify_docs_credentials)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    def custom_openapi(credentials: HTTPBasicCredentials = Depends(verify_docs_credentials)):
        return get_openapi(title=app.title, version=app.version, routes=app.routes)

elif MODE == "PROD":
    @app.get("/docs", include_in_schema=False)
    def docs_404():
        raise HTTPException(status_code=404)

    @app.get("/openapi.json", include_in_schema=False)
    def openapi_404():
        raise HTTPException(status_code=404)

    @app.get("/redoc", include_in_schema=False)
    def redoc_404():
        raise HTTPException(status_code=404)

# ── 6.4 — JWT ────────────────────────────────────────────────────────────────

@app.post("/login/jwt")
def login_jwt(data: LoginData):
    db_user = fake_users_db.get(data.username)
    if not db_user or not verify_password(data.password, db_user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_jwt({"sub": data.username})
    return {"access_token": token}

@app.get("/protected_resource")
def protected_resource(request: Request):
    username = get_username_from_token(request)
    return {"message": "Access granted", "user": username}

# ── 6.5 — JWT + rate limiting ─────────────────────────────────────────────────

@app.post("/register/v2", status_code=201)
@limiter.limit("1/minute")
def register_v2(request: Request, user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")
    hashed = hash_password(user.password)
    fake_users_db[user.username] = UserInDB(username=user.username, hashed_password=hashed)
    roles_db[user.username] = "user"
    return {"message": "New user created"}

@app.post("/login/v2")
@limiter.limit("5/minute")
def login_v2(request: Request, data: LoginData):
    found = None
    for key, val in fake_users_db.items():
        if secrets.compare_digest(key, data.username):
            found = val
            break
    if found is None:
        raise HTTPException(status_code=404, detail="User not found")
    if not verify_password(data.password, found.hashed_password):
        raise HTTPException(status_code=401, detail="Authorization failed")
    token = create_jwt({"sub": data.username})
    return {"access_token": token, "token_type": "bearer"}

# ── 7.1 — RBAC ───────────────────────────────────────────────────────────────

ROLE_PERMISSIONS = {
    "admin": ["create", "read", "update", "delete"],
    "user":  ["read", "update"],
    "guest": ["read"],
}

def require_permission(permission: str):
    def dependency(request: Request):
        username = get_username_from_token(request)
        role = roles_db.get(username, "guest")
        if permission not in ROLE_PERMISSIONS.get(role, []):
            raise HTTPException(status_code=403, detail="Forbidden")
        return username
    return dependency

@app.get("/resource")
def read_resource(username: str = Depends(require_permission("read"))):
    return {"message": "Here is your data", "user": username}

@app.post("/resource")
def create_resource(username: str = Depends(require_permission("create"))):
    return {"message": "Resource created", "user": username}

@app.put("/resource")
def update_resource(username: str = Depends(require_permission("update"))):
    return {"message": "Resource updated", "user": username}

@app.delete("/resource")
def delete_resource(username: str = Depends(require_permission("delete"))):
    return {"message": "Resource deleted", "user": username}

# ── 8.1 — SQLite register ────────────────────────────────────────────────────

@app.post("/register/db")
def register_db(user: User):
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        (user.username, user.password),
    )
    conn.commit()
    conn.close()
    return {"message": "User registered successfully!"}

# ── 8.2 — CRUD Todos ─────────────────────────────────────────────────────────

@app.post("/todos", status_code=201)
def create_todo(todo: TodoCreate):
    conn = get_db_connection()
    cursor = conn.execute(
        "INSERT INTO todos (title, description, completed) VALUES (?, ?, 0)",
        (todo.title, todo.description),
    )
    todo_id = cursor.lastrowid
    conn.commit()
    row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    return {
        "id": row["id"],
        "title": row["title"],
        "description": row["description"],
        "completed": bool(row["completed"]),
    }

@app.get("/todos/{todo_id}")
def get_todo(todo_id: int):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Todo not found")
    return {
        "id": row["id"],
        "title": row["title"],
        "description": row["description"],
        "completed": bool(row["completed"]),
    }

@app.put("/todos/{todo_id}")
def update_todo(todo_id: int, todo: TodoUpdate):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    title = todo.title if todo.title is not None else row["title"]
    description = todo.description if todo.description is not None else row["description"]
    completed = int(todo.completed) if todo.completed is not None else row["completed"]
    conn.execute(
        "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
        (title, description, completed, todo_id),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    return {
        "id": updated["id"],
        "title": updated["title"],
        "description": updated["description"],
        "completed": bool(updated["completed"]),
    }

@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
    conn.commit()
    conn.close()
    return {"message": f"Todo {todo_id} deleted successfully"}
