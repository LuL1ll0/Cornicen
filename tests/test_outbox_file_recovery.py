from datetime import datetime, timedelta, timezone
import errno
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from cornicen.notify.file import FileNotifier
from cornicen.outbox import Outbox
from cornicen.store import Store


class OutboxFileRecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / 'alerts.jsonl'
        self.database = str(Path(directory) / 'state.db')
        self.now = datetime(2026, 11, 3, tzinfo=timezone.utc)
        self.restart()

    def restart(self):
        if hasattr(self, 'store'):
            self.store.connection.close()
        self.store = Store(self.database)
        self.addCleanup(self.store.connection.close)
        self.store.migrate()
        self.outbox = Outbox(self.store, FileNotifier(self.path), lambda: self.now)

    def queue(self, record):
        self.store.queue(record, 'urgent', ['new match'], {'record_id': record}, self.now.isoformat())

    def records(self):
        data = self.path.read_bytes()
        self.assertTrue(data.endswith(b'\n'))
        return [json.loads(line)['record_id'] for line in data.splitlines()]

    def pending(self):
        return self.store.connection.execute(
            'SELECT attempts,next_attempt_at FROM outbox WHERE sent_at IS NULL').fetchall()

    def test_partial_line_is_repaired_after_restart(self):
        self.queue('first')
        self.assertEqual(self.outbox.flush(), 1)
        self.queue('café')
        write = os.write

        def cut_write(fd, data):
            end = bytes(data).index('é'.encode()) + 1
            write(fd, data[:end])
            raise KeyboardInterrupt('process stopped during append')

        with patch('cornicen.notify.file.os.write', side_effect=cut_write):
            with self.assertRaises(KeyboardInterrupt):
                self.outbox.flush()
        self.assertEqual(len(self.pending()), 1)
        self.assertTrue(self.path.read_bytes().endswith(b'\xc3'))
        self.restart()
        self.assertEqual(self.outbox.flush(), 1)
        self.assertEqual(self.records(), ['first', 'café'])
        self.assertEqual(self.pending(), [])

    def test_crash_before_append_and_after_sync(self):
        self.queue('new')
        with patch('cornicen.notify.file.os.write', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.outbox.flush()
        self.assertEqual(self.path.read_bytes(), b'')
        self.assertEqual(len(self.pending()), 1)

        self.restart()
        fsync = os.fsync

        def stop_after_sync(fd):
            fsync(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise KeyboardInterrupt

        with patch('cornicen.notify.file.os.fsync', side_effect=stop_after_sync):
            with self.assertRaises(KeyboardInterrupt):
                self.outbox.flush()
        self.assertEqual(self.records(), ['new'])
        self.assertEqual(len(self.pending()), 1)
        self.restart()
        self.assertEqual(self.outbox.flush(), 1)
        self.assertEqual(self.records(), ['new', 'new'])
        self.assertEqual(self.pending(), [])

    def test_sync_failures_hold_row_and_retry_syncs_existing_file(self):
        for barrier in ('file', 'folder'):
            with self.subTest(barrier=barrier):
                self.path.unlink(missing_ok=True)
                self.queue(barrier)
                calls = []
                fsync = os.fsync
                retrying = False

                def sync(fd):
                    kind = 'folder' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file'
                    calls.append(kind)
                    if kind == barrier and not retrying:
                        raise OSError('sync interrupted')
                    fsync(fd)

                with patch('cornicen.notify.file.os.fsync', side_effect=sync):
                    self.assertEqual(self.outbox.flush(), 0)
                    self.assertEqual(calls, ['file'] if barrier == 'file' else ['file', 'folder'])
                    retry, = self.pending()
                    self.assertEqual(retry['attempts'], 1)
                    self.now = datetime.fromisoformat(retry['next_attempt_at'])
                    self.restart()
                    self.assertTrue(self.path.exists())
                    sync_start = len(calls)
                    retrying = True
                    self.assertEqual(self.outbox.flush(), 1)
                    self.assertEqual(calls[sync_start:], ['file', 'folder'])
                self.assertEqual(self.records(), [barrier, barrier])
                self.assertEqual(self.pending(), [])

    def test_symlinked_path_syncs_the_folder_that_holds_the_file(self):
        configured, target = self.path.parent / 'configured', self.path.parent / 'target'
        configured.mkdir()
        target.mkdir()
        link = configured / 'alerts.jsonl'
        link.symlink_to(Path('..') / 'target' / 'alerts.jsonl')
        self.path = link
        self.restart()
        self.queue('new')
        synced = []
        fsync = os.fsync

        def sync(fd):
            status = os.fstat(fd)
            if stat.S_ISDIR(status.st_mode):
                synced.append((status.st_dev, status.st_ino))
            fsync(fd)

        with patch('cornicen.notify.file.os.fsync', side_effect=sync):
            self.assertEqual(self.outbox.flush(), 1)
        held = target.stat()
        self.assertEqual(synced, [(held.st_dev, held.st_ino)])
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.records(), ['new'])

    def test_folder_that_can_never_be_synced_does_not_repeat_the_alert(self):
        opened, fsync = os.open, os.fsync

        def refuse_folder(path, flags, *args, **kwargs):
            if flags & os.O_DIRECTORY:
                raise PermissionError(errno.EACCES, 'folder cannot be opened')
            return opened(path, flags, *args, **kwargs)

        def unsupported(code):
            def sync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError(code, 'folder cannot be synced')
                fsync(fd)
            return sync

        cases = (('open', refuse_folder), ('fsync', unsupported(errno.EINVAL)), ('fsync', unsupported(errno.ENOTSUP)))
        for name, fault in cases:
            with self.subTest(name=name):
                self.path.unlink(missing_ok=True)
                self.queue('new')
                with patch('cornicen.notify.file.os.' + name, side_effect=fault):
                    self.assertEqual(self.outbox.flush(), 1)
                self.assertEqual(self.records(), ['new'])
                self.assertEqual(self.pending(), [])

    def test_failed_tail_repair_prevents_append_then_retries(self):
        self.queue('new')
        fragment = b'{"record_id":' + b'x' * 9000
        self.path.write_bytes(fragment)
        with patch('cornicen.notify.file.os.ftruncate', side_effect=OSError('repair interrupted')):
            self.assertEqual(self.outbox.flush(), 0)
        self.assertEqual(self.path.read_bytes(), fragment)
        self.assertEqual(len(self.pending()), 1)
        self.now += timedelta(minutes=1)
        self.restart()
        self.assertEqual(self.outbox.flush(), 1)
        self.assertEqual(self.records(), ['new'])
        self.assertEqual(self.pending(), [])
