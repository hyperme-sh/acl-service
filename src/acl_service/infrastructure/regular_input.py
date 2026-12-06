"""Open operator inputs once and check the opened object before reading."""
from contextlib import contextmanager
import os
import stat


@contextmanager
def open_regular_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Operator input must be a regular file")
        yield stream
