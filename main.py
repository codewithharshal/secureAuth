from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError

from app.core.database.session import engine
from app.api.v1.auth import router as auth_router
from app.core.errors.validation_exception import validation_exception_handler

@asynccontextmanager
async def lifespan(app: FastAPI):
    yield

    await engine.dispose()


app = FastAPI(lifespan=lifespan)

app.add_exception_handler(RequestValidationError, validation_exception_handler) # type: ignore

app.include_router(auth_router, prefix="/api/v1")
