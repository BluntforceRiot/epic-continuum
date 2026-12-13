"""Exercise the plugin against fresh local stores, without a model or network."""
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest

from continuum import register
from continuum.core.store import ingest_file, roll_scroll_segment
from continuum.integrations.hermes_market import _session


class HermesMarketTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.root = self.path / "memory"
        self.config = {}
        self.hooks = {}
        self.tasks = {}
        ctx = SimpleNamespace(
            state=SimpleNamespace(data_dir=self.path),
            get_config=self.get_config,
            register_hook=self.hooks.__setitem__,
            register_idle_task=self.task,
        )
        register(ctx)
        self.assertEqual(set(self.hooks), {"pre_llm_call", "post_llm_call"})
        self.idle, self.schedule = self.tasks["continuum-workers"]

    def get_config(self, key, default=None):
        return self.config.get(key, default)

    def task(self, name, callback, **options):
        self.tasks[name] = callback, options

    def save(self, message, session="one", reply="Private answer"):
        self.hooks["post_llm_call"](
            session_id=session, user_message=message, assistant_response=reply,
            conversation_history=[{"content": "Hidden tool transcript"}],
        )

    def recall(self, session="one"):
        result = self.hooks["pre_llm_call"](session_id=session, user_message="What is the project?")
        return result["context"] if result else ""

    def test_empty_and_skipped_inputs(self):
        self.assertIsNone(self.idle(None))
        self.assertEqual(self.recall(), "")
        self.save("No note here")
        self.save("Remember this exactly:    ")
        self.save("Remember this exactly: Unscoped", session=None)
        self.save("Remember this exactly: " + "ë" * 5000)
        self.assertFalse(self.root.exists())

    def test_marked_default_and_worker_isolation(self):
        self.save("Remember this exactly: Project Copper Kite")
        self.idle(None)
        result = self.recall()
        self.assertIn("Copper Kite", result)
        self.assertNotIn("Private answer", result)
        self.assertNotIn("Hidden tool transcript", result)
        self.assertNotIn("Copper Kite", self.recall("two"))
        self.assertFalse(self.recall(None))

    def test_opt_in_sharing(self):
        self.save("Remember this exactly: Original note")
        self.config.update(share_marked=True, capture="turns")
        self.save("Remember this exactly: Shared note")
        self.save("Ordinary user message")
        self.idle(None)
        remote = self.recall("two")
        self.assertIn("Shared note", remote)
        for private in ("Original note", "Ordinary user message", "Private answer"):
            self.assertNotIn(private, remote)
        self.config["share_marked"] = False
        self.assertNotIn("Shared note", self.recall("two"))

    def test_capture_and_recall_switches(self):
        self.config["capture"] = "turns"
        self.save("Ordinary user message")
        self.config["capture"] = "off"
        self.save("Remember this exactly: Skipped")
        result = self.recall()
        self.assertIn("Ordinary user message", result)
        self.assertIn("Private answer", result)
        self.assertNotIn("Skipped", result)
        self.config["recall"] = False
        self.assertFalse(self.recall())

    def test_all_worker_roles(self):
        self.assertEqual(self.schedule["interval_hours"], 1)
        self.assertEqual(self.schedule["min_idle_hours"] * 60, 5)
        self.assertEqual(self.schedule["first_run"], "immediate")
        self.save("Remember this exactly: Project Copper Kite")
        self.assertIn("processed — 1", self.idle(None))
        sample = self.path / "sample.txt"
        sample.write_text("Orange and blue.", encoding="utf-8")
        ingest_file(self.root, path=sample, title="Sample")
        roll_scroll_segment(self.root, session_id=_session("one"), start_seq=1, end_seq=1)
        self.idle(None)
        self.assertIn("processed — 0", self.idle(None))
        db = sqlite3.connect((self.root / "catalog" / "catalog.sqlite3").as_uri() + "?mode=ro", uri=True)
        self.addCleanup(db.close)
        rows = db.execute("SELECT role, status, count(*) FROM queue_jobs GROUP BY 1, 2")
        self.assertEqual(
            set(rows), {("scribe", "succeeded", 1), ("librarian", "succeeded", 2),
                        ("archivist", "succeeded", 2)},
        )


if __name__ == "__main__":
    unittest.main()
