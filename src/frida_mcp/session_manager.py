from __future__ import annotations

import json
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional


@dataclass
class ScriptState:
    script: Any
    script_id: str


@dataclass
class SessionState:
    session: Any
    process_id: int
    device_id: str
    lock: threading.RLock = field(default_factory=threading.RLock)
    messages: Deque[Dict[str, Any]] = field(default_factory=deque)
    message_bytes: int = 0
    dropped_messages: int = 0
    scripts: Dict[str, ScriptState] = field(default_factory=dict)


class SessionManager:
    def __init__(self, max_messages: int = 1000, max_message_bytes: int = 1_048_576):
        self.max_messages = max_messages
        self.max_message_bytes = max_message_bytes
        self._sessions: Dict[str, SessionState] = {}
        self._lock = threading.RLock()

    def create(self, session: Any, process_id: int, device_id: str) -> str:
        session_id = f"session_{uuid.uuid4().hex}"
        state = SessionState(
            session=session, process_id=process_id, device_id=device_id
        )
        with self._lock:
            self._sessions[session_id] = state

        def on_detached(*_args: Any) -> None:
            self._remove(session_id, detach=False)

        session.on("detached", on_detached)
        return session_id

    def list(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "session_id": session_id,
                    "process_id": state.process_id,
                    "device_id": state.device_id,
                    "script_ids": list(state.scripts),
                }
                for session_id, state in self._sessions.items()
            ]

    def execute(
        self,
        session_id: str,
        javascript_code: str,
        keep_alive: bool = False,
        timeout_seconds: float = 5.0,
    ) -> Dict[str, Any]:
        state = self._get(session_id)
        receipt_event = threading.Event()
        receipt: Dict[str, Any] = {}
        script_id = f"script_{uuid.uuid4().hex}"
        source = self._wrap(javascript_code)
        script = state.session.create_script(source)

        def on_message(message: Dict[str, Any], data: Optional[bytes]) -> None:
            payload = message.get("payload")
            if (
                message.get("type") == "send"
                and isinstance(payload, dict)
                and payload.get("type") == "execution_receipt"
            ):
                receipt.update(payload)
                receipt_event.set()
                return
            if keep_alive:
                self._enqueue(state, message, data)

        script.on("message", on_message)
        try:
            script.load()
        except Exception:
            self._safe_unload(script)
            raise
        if not receipt_event.wait(timeout_seconds):
            self._safe_unload(script)
            raise TimeoutError(
                f"Script did not return an execution receipt within {timeout_seconds:g} seconds"
            )

        result = self._receipt_result(receipt)
        if keep_alive and result["status"] == "success":
            with state.lock:
                state.scripts[script_id] = ScriptState(
                    script=script, script_id=script_id
                )
            result.update({"script_id": script_id, "script_unloaded": False})
        else:
            self._safe_unload(script)
            result["script_unloaded"] = True
        return result

    def get_messages(self, session_id: str, clear: bool = True) -> Dict[str, Any]:
        state = self._get(session_id)
        with state.lock:
            messages = list(state.messages)
            dropped = state.dropped_messages
            if clear:
                state.messages.clear()
                state.message_bytes = 0
                state.dropped_messages = 0
        return {
            "session_id": session_id,
            "messages_retrieved": len(messages),
            "dropped_messages": dropped,
            "messages": messages,
        }

    def unload_script(self, session_id: str, script_id: str) -> None:
        state = self._get(session_id)
        with state.lock:
            script_state = state.scripts.pop(script_id, None)
        if script_state is None:
            raise ValueError(f"Script {script_id} not found in session {session_id}")
        self._safe_unload(script_state.script)

    def detach(self, session_id: str) -> None:
        self._remove(session_id, detach=True)

    def _get(self, session_id: str) -> SessionState:
        with self._lock:
            state = self._sessions.get(session_id)
        if state is None:
            raise ValueError(f"Session {session_id} not found")
        return state

    def _remove(self, session_id: str, detach: bool) -> None:
        with self._lock:
            state = self._sessions.pop(session_id, None)
        if state is None:
            return
        with state.lock:
            scripts = list(state.scripts.values())
            state.scripts.clear()
        for script_state in scripts:
            self._safe_unload(script_state.script)
        if detach:
            try:
                state.session.detach()
            except Exception:
                pass

    def _enqueue(
        self, state: SessionState, message: Dict[str, Any], data: Optional[bytes]
    ) -> None:
        item = {
            "type": message.get("type"),
            "payload": message.get("payload"),
            "data": data.hex() if data else None,
        }
        size = len(json.dumps(item, default=str).encode("utf-8"))
        with state.lock:
            while state.messages and (
                len(state.messages) >= self.max_messages
                or state.message_bytes + size > self.max_message_bytes
            ):
                removed = state.messages.popleft()
                state.message_bytes -= len(
                    json.dumps(removed, default=str).encode("utf-8")
                )
                state.dropped_messages += 1
            if size > self.max_message_bytes:
                state.dropped_messages += 1
                return
            state.messages.append(item)
            state.message_bytes += size

    @staticmethod
    def _safe_unload(script: Any) -> None:
        try:
            script.unload()
        except Exception:
            pass

    @staticmethod
    def _receipt_result(receipt: Dict[str, Any]) -> Dict[str, Any]:
        error = receipt.get("error")
        if error:
            return {
                "status": "error",
                "error": error.get("message", "Script execution failed"),
                "stack": error.get("stack"),
                "initial_logs": receipt.get("initial_logs", []),
                "initial_logs_dropped": receipt.get("initial_logs_dropped", 0),
            }
        return {
            "status": "success",
            "result": receipt.get("result", "undefined"),
            "initial_logs": receipt.get("initial_logs", []),
            "initial_logs_dropped": receipt.get("initial_logs_dropped", 0),
        }

    @staticmethod
    def _wrap(javascript_code: str) -> str:
        encoded = json.dumps(javascript_code)
        return f"""
        (function() {{
            const initialLogs = [];
            let initialLogsDropped = 0;
            const originalLog = console.log;
            console.log = function() {{
                const args = Array.prototype.slice.call(arguments);
                const line = args.map(function(arg) {{
                    return typeof arg === 'object' ? JSON.stringify(arg) : String(arg);
                }}).join(' ').slice(0, 4096);
                if (initialLogs.length < 100) initialLogs.push(line);
                else initialLogsDropped++;
                originalLog.apply(console, arguments);
            }};
            let scriptResult;
            let scriptError;
            try {{ scriptResult = (0, eval)({encoded}); }}
            catch (e) {{ scriptError = {{ message: String(e), stack: e.stack }}; }}
            console.log = originalLog;
            send({{
                type: 'execution_receipt',
                result: scriptError ? undefined : (scriptResult === undefined ? 'undefined' : String(scriptResult)),
                error: scriptError,
                initial_logs: initialLogs,
                initial_logs_dropped: initialLogsDropped
            }});
        }})();
        """
