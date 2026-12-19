"""Public errors; response bodies are available without appearing in diagnostics."""

from .response import ResponseMeta


class WhoisJsonApiError(Exception):
    def __init__(
        self,
        message: str,
        *,
        code: str | int | None = None,
        meta: ResponseMeta | None = None,
        raw: bytes | None = None,
    ) -> None:
        super().__init__("WhoisJSONAPI request failed.")
        self.message = message
        self.code = code
        self.meta = meta
        self.raw = raw

    def __str__(self) -> str:
        return "WhoisJSONAPI request failed."

    @property
    def status_code(self) -> int | None:
        return self.meta.status_code if self.meta is not None else None


class ValidationError(WhoisJsonApiError):
    pass


class ApiError(WhoisJsonApiError):
    pass


class AuthenticationError(ApiError):
    pass


class PermissionError(ApiError):
    pass


class RateLimitError(ApiError):
    pass


class NetworkError(WhoisJsonApiError):
    pass


class TimeoutError(NetworkError):
    pass


class ResponseError(WhoisJsonApiError):
    pass
