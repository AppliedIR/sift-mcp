"""The start of a record that is longer than the byte budget on its own."""


def cut_record(text: str, byte_budget: int, what: str) -> tuple[str, int, str]:
    """``text`` cut to the byte budget, never mid-character, its size in bytes,
    and the note that says it was cut."""
    # a character is a byte or more: a text of many MB is never encoded whole
    raw = text[:byte_budget].encode("utf-8", errors="replace")[:byte_budget]
    cut = raw.decode("utf-8", errors="ignore")
    size = len(cut.encode("utf-8"))
    note = f"{what} is over the reply limit: only its first {size} bytes are given"
    return cut, size, note
