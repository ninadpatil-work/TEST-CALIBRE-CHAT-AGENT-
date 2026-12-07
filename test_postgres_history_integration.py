import os
import unittest
import uuid

from app.postgres_memory import PostgresConversationStore


TEST_DATABASE_URL = os.getenv("CHAT_TEST_POSTGRES_URL", "").strip()


@unittest.skipUnless(TEST_DATABASE_URL, "Set CHAT_TEST_POSTGRES_URL to an approved isolated test PostgreSQL database.")
class PostgresHistoryIntegrationAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = PostgresConversationStore(TEST_DATABASE_URL, retention_days=1)

    def test_conversation_and_session_are_owner_scoped(self):
        user_a = "acceptance-a-" + uuid.uuid4().hex
        user_b = "acceptance-b-" + uuid.uuid4().hex
        conversation = self.store.create_conversation(user_a, "SYN-PROJECT", "SYN-RELEASE")
        conversation_id = conversation["conversation_id"]
        token, _ = self.store.create_session(user_a, absolute_hours=1)
        try:
            self.store.append_message(user_a, conversation_id, "user", "Isolated acceptance message")
            self.assertIsNotNone(self.store.get_conversation(user_a, conversation_id))
            self.assertIsNone(self.store.get_conversation(user_b, conversation_id))
            self.assertEqual(self.store.list_conversations(user_b), [])
            self.assertFalse(self.store.delete_conversation(user_b, conversation_id))
        finally:
            self.store.delete_conversation(user_a, conversation_id)
            self.store.revoke_session(token)


if __name__ == "__main__":
    unittest.main()
