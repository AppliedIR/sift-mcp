"""The OpenCTI version is read on its own: a token that may not read the
platform's dependencies still gives the server's version."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from opencti_mcp.client import OpenCTIClient
from opencti_mcp.config import Config, SecretStr

VERSION = "7.260930.0"
FORBIDDEN = {
    "message": "You are not allowed to do this.",
    "path": ["about", "dependencies"],
    "extensions": {"code": "FORBIDDEN_ACCESS"},
}


class _Server:
    """Answers `about` as the server does for a token with or without the
    settings capability that `about.dependencies` needs."""

    def __init__(self, may_read_dependencies: bool, raises: bool = False) -> None:
        self.may_read_dependencies = may_read_dependencies
        self.raises = raises
        self.queries: list[str] = []

    def query(self, query: str) -> dict:
        self.queries.append(query)
        if "dependencies" in query and not self.may_read_dependencies:
            # dependencies is non-null in the schema, so the error nulls about
            if self.raises:
                raise ValueError(FORBIDDEN)
            return {"data": {"about": None}, "errors": [FORBIDDEN]}
        about: dict = {}
        if "version" in query.split("dependencies")[0]:
            about["version"] = VERSION
        if "dependencies" in query:
            about["dependencies"] = [
                {"name": "node", "version": "22.0.0"},
                {"name": "@opencti/platform", "version": VERSION},
            ]
        return {"data": {"about": about}}


def _info(server: _Server) -> dict:
    config = Config(
        opencti_url="http://localhost:8080", opencti_token=SecretStr("test-token")
    )
    client = OpenCTIClient(config)
    with (
        patch.object(client, "connect", return_value=server),
        patch.object(client, "is_available", return_value=True),
    ):
        return client.get_server_info()


@pytest.mark.parametrize("raises", [False, True], ids=["about-null", "query-raises"])
def test_a_token_that_may_not_read_dependencies_still_gives_the_version(raises):
    info = _info(_Server(may_read_dependencies=False, raises=raises))
    assert info["version"] == VERSION
    assert info["platform_version"] is None


def test_a_token_that_may_read_dependencies_gives_both_versions():
    info = _info(_Server(may_read_dependencies=True))
    assert info["version"] == VERSION
    assert info["platform_version"] == VERSION
