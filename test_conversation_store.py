import contextlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app.memory import ConversationStore


class ConversationStoreAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = Path(self.temp_dir.name) / "history.sqlite3"
        self.store = ConversationStore(self.path, retention_days=30)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_history_persists_and_resumes_after_store_reopen(self):
        created = self.store.create_conversation("user-a", "TC-DEMO-PAY", "TC-DEMO-PAY-R1")
        conversation_id = created["conversation_id"]
        self.store.append_message("user-a", conversation_id, "user", "Show execution progress")
        self.store.append_message(
            "user-a", conversation_id, "assistant", "Evidence-backed answer", {"intent": "execution"}
        )

        reopened = ConversationStore(self.path, retention_days=30)
        restored = reopened.get_conversation("user-a", conversation_id)
        self.assertEqual([message["role"] for message in restored["messages"]], ["user", "assistant"])
        self.assertEqual(restored["messages"][1]["metadata"]["intent"], "execution")

    def test_users_cannot_list_read_or_delete_other_users_history(self):
        created = self.store.create_conversation("user-a", "TC-DEMO-PAY", "TC-DEMO-PAY-R1")
        conversation_id = created["conversation_id"]
        self.store.append_message("user-a", conversation_id, "user", "private question")

        self.assertEqual(self.store.list_conversations("user-b"), [])
        self.assertIsNone(self.store.get_conversation("user-b", conversation_id))
        self.assertFalse(self.store.delete_conversation("user-b", conversation_id))
        self.assertIsNotNone(self.store.get_conversation("user-a", conversation_id))

    def test_delete_removes_conversation_and_messages(self):
        created = self.store.create_conversation("user-a", "TC-DEMO-PAY", "TC-DEMO-PAY-R1")
        conversation_id = created["conversation_id"]
        self.store.append_message("user-a", conversation_id, "user", "question")

        self.assertTrue(self.store.delete_conversation("user-a", conversation_id))
        self.assertIsNone(self.store.get_conversation("user-a", conversation_id))
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)

    def test_expired_history_is_purged(self):
        created = self.store.create_conversation("user-a", "TC-DEMO-PAY", "TC-DEMO-PAY-R1")
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            with connection:
                connection.execute(
                    "UPDATE conversations SET expires_at = '2000-01-01T00:00:00+00:00' WHERE conversation_id = ?",
                    (created["conversation_id"],),
                )
        self.assertEqual(self.store.list_conversations("user-a"), [])

    def test_session_token_is_hashed_and_csrf_is_checked(self):
        token, csrf = self.store.create_session("user-a", absolute_hours=1)
        with contextlib.closing(sqlite3.connect(self.path)) as connection:
            saved_hash = connection.execute("SELECT token_hash FROM auth_sessions").fetchone()[0]
        self.assertNotEqual(saved_hash, token)
        self.assertTrue(self.store.verify_csrf({"csrf_hash": self._hash(csrf)}, csrf))
        self.assertFalse(self.store.verify_csrf({"csrf_hash": self._hash(csrf)}, "wrong"))

    @staticmethod
    def _hash(value: str) -> str:
        import hashlib

        return hashlib.sha256(value.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    unittest.main()
