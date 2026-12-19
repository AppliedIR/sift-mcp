"""The mode of the files written into a case.

wintools reads the active case over Samba, where the examiner can be the guest
account: a 0600 file is refused there, and a 0640 one reads. So a case file is
0640 when it is made, whatever the umask. One already there keeps its mode.
"""

from __future__ import annotations

import contextlib
import os
import stat

CASE_FILE_MODE = 0o640


def open_case_file(path: str | os.PathLike, flags: int) -> int:
    """Open a case file, for ``open(..., opener=open_case_file)`` or as a
    descriptor. Made here: 0640. Already there, or made by another process
    since: opened as it is, its mode left (FileExistsError with O_EXCL)."""
    try:
        fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, CASE_FILE_MODE)
    except FileExistsError:
        if flags & os.O_EXCL:
            raise
        return os.open(path, flags, CASE_FILE_MODE)
    with contextlib.suppress(OSError):  # a filesystem without modes
        os.fchmod(fd, CASE_FILE_MODE)
    return fd


def replacement_mode(fd: int, path: str | os.PathLike) -> None:
    """Set the mode of the temp file ``fd`` that is about to replace ``path``:
    0640, or the mode of the regular file there when its group can read it."""
    mode = CASE_FILE_MODE
    with contextlib.suppress(OSError):  # nothing there yet
        st = os.lstat(path)
        if stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_IRGRP:
            mode = st.st_mode & 0o777
    with contextlib.suppress(OSError):  # a filesystem without modes
        os.fchmod(fd, mode)
