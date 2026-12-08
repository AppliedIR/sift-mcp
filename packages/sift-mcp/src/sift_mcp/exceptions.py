"""Sift-mcp exceptions."""

from __future__ import annotations


class SiftError(Exception):
    """Base exception for sift-mcp."""


class ToolNotFoundError(SiftError):
    """Tool binary not found on system."""


class DeniedBinaryError(SiftError):
    """Raised when a binary is on the hard denylist."""


class ExecutionError(SiftError):
    """Tool execution failed."""


class NotStartedError(ExecutionError):
    """The command was never started: nothing ran."""


class ExecutionTimeoutError(SiftError):
    """Tool execution timed out. ``result``: what the run produced by then
    (the executor's response, its output saved), when there is one.
    ``shape_error``: the OutputShapeError shaping that output raised, if any;
    the timeout stays the reason the run ended."""

    shape_error: OutputShapeError | None = None

    def __init__(self, message: str, result: dict | None = None):
        super().__init__(message)
        self.result = result


class OutputShapeError(SiftError):
    """A command ran, but its output couldn't be shaped for the reply. Its
    exec result, raw output cut to the byte budget, is ``result``."""

    def __init__(self, error: BaseException, result: dict):
        super().__init__(f"the output couldn't be shaped: {type(error).__name__}")
        self.result = result


# Backward compatibility alias
TimeoutError = ExecutionTimeoutError
