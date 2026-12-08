"""Valhuntir case dashboard — web-based finding review interface."""

import json

from starlette import responses


class JSONResponse(responses.JSONResponse):
    """JSON in ASCII. A name holding a byte that isn't UTF-8 (a lone surrogate)
    goes out as its exact escape, \\udcxx, where UTF-8 would raise."""

    def render(self, content) -> bytes:
        return json.dumps(content, allow_nan=False, separators=(",", ":")).encode()
