from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.concurrency import run_in_threadpool

from fasterapi_auth import Auth, User

auth = Auth(
    "auth.sqlite3", "http://127.0.0.1:8000", allow_insecure_localhost=True
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await run_in_threadpool(auth.init_db)
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(auth.router, prefix="/auth")


@app.get("/me")
def me(user: User = Depends(auth.current_user)):
    return user


@app.get("/admin")
def admin(user: User = Depends(auth.require_admin)):
    return user
