import tempfile
import unittest
from pathlib import Path

from cornicen.store import Store


class OutboxStartupTests(unittest.TestCase):
    def test_current_database_rows_survive_two_starts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'state.db')
            store = Store(path)
            with store.connection as db:
                store.migrate()
                db.execute("""INSERT INTO outbox
                    (pair_key,urgency,reasons_json,body_json,due_at,enqueued_at,attempts,next_attempt_at)
                    VALUES ('w|c','urgent','[]','{}','2026-11-03T08:00:00+00:00',
                            '2026-11-03T07:00:00+00:00',2,'2026-11-03T09:00:00+00:00')""")
                db.execute("INSERT INTO adapter_state(source,baseline_members) VALUES ('fixture_a','[]')")
                before = list(db.iterdump())
            db.close()

            for start in (1, 2):
                with self.subTest(start=start):
                    store = Store(path)
                    db = store.connection
                    try:
                        store.migrate()
                        self.assertEqual(
                            db.execute('SELECT due_at FROM outbox').fetchone()[0],
                            '2026-11-03T08:00:00+00:00')
                        self.assertEqual(list(db.iterdump()), before)
                        self.assertEqual(db.total_changes, 0)
                    finally:
                        db.close()
