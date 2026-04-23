# FastAPI КР3

## Установка и запуск

```bash
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --reload
```

## Переменные окружения

| Переменная     | Описание                        | По умолчанию |
|----------------|---------------------------------|--------------|
| MODE           | DEV или PROD                    | DEV          |
| DOCS_USER      | Логин для /docs (только DEV)    | admin        |
| DOCS_PASSWORD  | Пароль для /docs (только DEV)   | secret       |
| JWT_SECRET     | Секрет для подписи JWT          | jwt-secret-key-2024 |

## Тестирование

```bash
# 6.1 — Basic Auth
curl -u admin:secret123 http://localhost:8000/login

# 6.2 — Регистрация + логин с bcrypt
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"user1","password":"correctpass"}' \
  http://localhost:8000/register

curl -u user1:correctpass http://localhost:8000/login/basic

# 6.3 — Документация (DEV)
curl -u admin:secret http://localhost:8000/docs

# 6.4 — JWT
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"adminpass"}' \
  http://localhost:8000/login/jwt

curl -H "Authorization: Bearer <token>" http://localhost:8000/protected_resource

# 6.5 — rate-limited регистрация и логин
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"qwerty123"}' \
  http://localhost:8000/register/v2

# 8.1 — SQLite регистрация
curl -X POST -H "Content-Type: application/json" \
  -d '{"username":"test_user","password":"12345"}' \
  http://localhost:8000/register/db

# 8.2 — Todos CRUD
curl -X POST -H "Content-Type: application/json" \
  -d '{"title":"Buy groceries","description":"Milk, eggs, bread"}' \
  http://localhost:8000/todos

curl http://localhost:8000/todos/1

curl -X PUT -H "Content-Type: application/json" \
  -d '{"completed":true}' \
  http://localhost:8000/todos/1

curl -X DELETE http://localhost:8000/todos/1
```
