"""Uniform API error model: {code, message, requestId, retryable}."""

from __future__ import annotations

import uuid
from typing import Any


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retryable = retryable

    def body(self, request_id: str | None = None) -> dict[str, Any]:
        return error_body(self.code, self.message, request_id, self.retryable)


def error_body(code: str, message: str, request_id: str | None = None, retryable: bool = False) -> dict[str, Any]:
    return {"code": code, "message": message, "requestId": request_id or str(uuid.uuid4()), "retryable": retryable}


def unauthorized(message: str = "authentication required") -> ApiError:
    return ApiError(401, "UNAUTHENTICATED", message)


def forbidden(message: str = "permission denied") -> ApiError:
    return ApiError(403, "FORBIDDEN", message)


def conflict(code: str, message: str) -> ApiError:
    return ApiError(409, code, message)


def invalid(code: str, message: str) -> ApiError:
    return ApiError(422, code, message)


def unavailable(message: str) -> ApiError:
    return ApiError(503, "SERVICE_UNAVAILABLE", message, retryable=True)
