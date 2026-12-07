from typing import Any

from fastapi.responses import JSONResponse


def error_response(
    message: str,
    data: Any = None,
    status_code: int = 400,
):
    return JSONResponse(
        status_code=status_code,
        content={
            "success": False,
            "message": message,
            "data": data,
        },
    )
