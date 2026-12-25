"""Durable JSONL delivery for local dry runs."""

from dataclasses import asdict
import errno
import json
import os
from pathlib import Path


def _repair_tail(fd):
    end = os.lseek(fd, 0, os.SEEK_END)
    offset = end
    while offset:
        start = max(0, offset - 8192)
        chunk = os.pread(fd, offset - start, start)
        if len(chunk) != offset - start:
            raise OSError('short read in notification file')
        newline = chunk.rfind(b'\n')
        if newline >= 0:
            intact_end = start + newline + 1
            if intact_end != end:
                os.ftruncate(fd, intact_end)
            return
        offset = start
    if end:
        os.ftruncate(fd, 0)


def _sync_folder(path):
    """Sync a folder. One that can never be opened or synced is skipped: a retry would only repeat the alert."""
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except PermissionError:
        return
    try:
        os.fsync(directory)
    except OSError as error:
        if error.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(directory)


class FileNotifier:
    def __init__(self, path):
        self.path = Path(path)
        if self.path.exists():
            self.path.chmod(0o600)

    def send(self, n):
        try:
            line = memoryview((json.dumps(asdict(n), ensure_ascii=False) + '\n').encode('utf-8'))
            # Follow a symlink once, so the folder synced below is the one holding the file.
            path = os.path.realpath(self.path)
            fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_RDWR, 0o600)
            try:
                os.fchmod(fd, 0o600)
                _repair_tail(fd)
                while line:
                    written = os.write(fd, line)
                    if not written:
                        return False
                    line = line[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            # An existing file may be a retry after a failed directory sync.
            _sync_folder(os.path.dirname(path))
            return True
        except (OSError, ValueError, TypeError):
            return False
