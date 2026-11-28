"""Reading untrusted request bodies."""
from __future__ import annotations

from starlette.requests import Request


async def json_object(request: Request) -> dict:
    """The request body as a JSON object.

    Anything else — malformed JSON, a bare string, a number, ``null``, an
    array, an unreadable body — yields an empty object, so handlers can use
    ``.get`` on it without an unauthenticated caller being able to make them
    raise."""
    try:
        body = await request.json()
    except (ValueError, OSError):
        return {}
    return body if isinstance(body, dict) else {}
