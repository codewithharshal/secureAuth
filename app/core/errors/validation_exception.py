from fastapi import Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError

from app.responses.error_response import error_response

async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
):
    errors = [
        {"field": error["loc"][-1], "message": error["msg"]}
        for error in exc.errors()
    ]

    return error_response(
        message="Validation failed",
        data=jsonable_encoder(errors),
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
    )
