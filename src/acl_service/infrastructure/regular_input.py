"""Open verified paths for offline operator commands."""
from contextlib import contextmanager
import os
from pathlib import Path
import stat


@contextmanager
def open_operator_parent(path):
    path = Path(path).absolute()
    if not path.name or ".." in path.parts:
        raise ValueError("Operator path must name a file without parent traversal")

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, directory_flags)
    try:
        for part in path.parent.parts[1:]:
            child = os.open(os.path.basename(part), directory_flags, dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            if info.st_uid not in (0, os.geteuid()) or (
                info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
            ):
                raise ValueError("Operator path must use directories protected from other writers")
        yield directory, os.path.basename(path)
    finally:
        os.close(directory)


@contextmanager
def open_regular_input(path):
    with open_operator_parent(path) as (directory, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("Operator input must be a regular file")
            yield stream
