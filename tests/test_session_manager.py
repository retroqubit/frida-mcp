import unittest

from frida_mcp.session_manager import SessionManager


class FakeScript:
    def __init__(self, source):
        self.source = source
        self.handler = None
        self.unloaded = False

    def on(self, event, handler):
        assert event == "message"
        self.handler = handler

    def load(self):
        self.handler(
            {
                "type": "send",
                "payload": {
                    "type": "execution_receipt",
                    "result": "ok",
                    "error": None,
                    "initial_logs": [],
                },
            },
            None,
        )

    def unload(self):
        self.unloaded = True

    def emit(self, payload):
        self.handler({"type": "send", "payload": payload}, None)


class SilentScript(FakeScript):
    def load(self):
        pass


class ErrorScript(FakeScript):
    def load(self):
        self.handler(
            {
                "type": "send",
                "payload": {
                    "type": "execution_receipt",
                    "result": None,
                    "error": {"message": "boom", "stack": "stack"},
                    "initial_logs": [],
                },
            },
            None,
        )


class FakeSession:
    def __init__(self):
        self.handler = None
        self.scripts = []
        self.detached = False

    def on(self, event, handler):
        assert event == "detached"
        self.handler = handler

    def create_script(self, source):
        script = FakeScript(source)
        self.scripts.append(script)
        return script

    def detach(self):
        self.detached = True
        self.handler("application-requested", None)


class ScriptFactorySession(FakeSession):
    def __init__(self, script_type):
        super().__init__()
        self.script_type = script_type

    def create_script(self, source):
        script = self.script_type(source)
        self.scripts.append(script)
        return script


class SessionManagerTests(unittest.TestCase):
    def test_nonpersistent_script_is_unloaded(self):
        session = FakeSession()
        manager = SessionManager()
        session_id = manager.create(session, 7, "remote")
        result = manager.execute(session_id, "1 + 1")
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["script_unloaded"])
        self.assertTrue(session.scripts[0].unloaded)

    def test_persistent_script_can_be_unloaded(self):
        session = FakeSession()
        manager = SessionManager()
        session_id = manager.create(session, 7, "remote")
        result = manager.execute(session_id, "Interceptor", keep_alive=True)
        manager.unload_script(session_id, result["script_id"])
        self.assertTrue(session.scripts[0].unloaded)
        self.assertEqual(manager.list()[0]["script_ids"], [])

    def test_message_queue_is_bounded(self):
        session = FakeSession()
        manager = SessionManager(max_messages=2, max_message_bytes=10000)
        session_id = manager.create(session, 7, "remote")
        manager.execute(session_id, "hook", keep_alive=True)
        script = session.scripts[0]
        for number in range(3):
            script.emit({"number": number})
        result = manager.get_messages(session_id)
        self.assertEqual(result["messages_retrieved"], 2)
        self.assertEqual(result["dropped_messages"], 1)

    def test_detach_cleans_scripts_and_session(self):
        session = FakeSession()
        manager = SessionManager()
        session_id = manager.create(session, 7, "remote")
        manager.execute(session_id, "hook", keep_alive=True)
        manager.detach(session_id)
        self.assertTrue(session.detached)
        self.assertTrue(session.scripts[0].unloaded)
        self.assertEqual(manager.list(), [])

    def test_session_ids_do_not_collide(self):
        manager = SessionManager()
        first = manager.create(FakeSession(), 7, "remote")
        second = manager.create(FakeSession(), 7, "remote")
        self.assertNotEqual(first, second)

    def test_timeout_unloads_script(self):
        session = ScriptFactorySession(SilentScript)
        manager = SessionManager()
        session_id = manager.create(session, 7, "remote")
        with self.assertRaises(TimeoutError):
            manager.execute(
                session_id, "never replies", keep_alive=True, timeout_seconds=0.01
            )
        self.assertTrue(session.scripts[0].unloaded)
        self.assertEqual(manager.list()[0]["script_ids"], [])

    def test_failed_persistent_script_is_unloaded(self):
        session = ScriptFactorySession(ErrorScript)
        manager = SessionManager()
        session_id = manager.create(session, 7, "remote")
        result = manager.execute(session_id, "throw new Error()", keep_alive=True)
        self.assertEqual(result["status"], "error")
        self.assertTrue(result["script_unloaded"])
        self.assertTrue(session.scripts[0].unloaded)


if __name__ == "__main__":
    unittest.main()
