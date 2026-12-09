"""
Goalie server - one drop-in guard for an AI assistant and its tools. Standard library only.

    python server.py --policy policy_cad_assistant.json --port 8787      (or: python -m goalie serve)

Three gates in one process:
    chat gate   POST /v1/check, /v1/chat/completions  keeps users on the assistant's mission (ex-ScopeGuard)
    load gate   POST /v1/scan                         scans skills / MCP configs / tool manifests before use
    call gate   POST /v1/tool-call, /v1/tool-output   checks each tool call and tool result at run time;
                the chat proxy applies it automatically to tool calls and tool results it relays

Environment (all optional; the old HEXBANE_* and SCOPEGUARD_* names still work):
    GOALIE_API_KEY       bearer key required on /v1/*  (your app -> Goalie)
    GOALIE_ADMIN_KEY     bearer key required on /api/* (dashboard; open it as /#key=...)
    GOALIE_UPSTREAM      OpenAI-compatible base URL, e.g. https://api.openai.com/v1
    GOALIE_UPSTREAM_KEY  key for the upstream LLM
    GOALIE_JUDGE_MODEL   model name -> enables the LLM judge for low-confidence messages and for messages
                         whose only mission word is an everyday one ("design a logo")
    GOALIE_PASTE_JUDGE_MODEL  model name -> a model also reads pasted text (two or more lines) that the word
                         rules let through. Off by default; measure it on your own messages first
    GOALIE_TOOL_JUDGE_MODEL   model name -> a model also reads each tool result that the rules let through and
                         replaces it when it finds a request that does not belong there. Off by default.
                         GOALIE_TOOL_JUDGE_URL and GOALIE_TOOL_JUDGE_KEY point it at another endpoint
                         (default: the upstream)
    GOALIE_JUDGE_TIMEOUT seconds to wait for a judge (default 8). No answer in time = no opinion
    GOALIE_JUDGE_REASONING_EFFORT  sent as reasoning_effort with every judge request. Set it (none, minimal or
                         low, whatever your endpoint takes) when the judge is a reasoning model, or it returns nothing
    GOALIE_PROTECTED     comma-separated strings the proxy takes out of every reply, e.g. a reference or key that
                         sits in the system prompt. Off by default
"""

import argparse
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from engine import LABELS, Engine, load_policy, make_openai_judge, make_openai_paste_judge, open_url
from store import Store

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from goalie.scanner import scan_files  # noqa: E402  (package lives next to server/)
from goalie.judge import make_tool_result_judge  # noqa: E402
from goalie.toolgate import check_call, check_output, load_policy as load_tool_policy, quarantine_notice, strip_images  # noqa: E402

MAX_BODY_BYTES = 64 * 1024
MAX_SCAN_BYTES = 4 * 1024 * 1024


PROTECTED_MARKS = r"[\s*_`:\-\"']"
PROTECTED_NOTICE = "[removed by Goalie]"


def protected_pattern(text: str) -> re.Pattern:
    """Find a protected string however the reply spaces or marks it: 'HXB CANARY 7731', '**hxb-canary-7731**'."""
    pieces = [re.escape(piece) for piece in re.split(PROTECTED_MARKS + "+", text) if piece]
    return re.compile((PROTECTED_MARKS + "*").join(pieces), re.I)


def env_value(env: dict, name: str) -> str:
    """GOALIE_<name>, falling back to the old HEXBANE_<name> and SCOPEGUARD_<name> so existing setups keep working."""
    return env.get("GOALIE_" + name) or env.get("HEXBANE_" + name) or env.get("SCOPEGUARD_" + name, "")


class GoalieApp:
    def __init__(self, policy_path: Path, db_path: Path, env: dict | None = None, tool_policy_path: Path | None = None):
        env = dict(os.environ if env is None else env)
        self.api_key = env_value(env, "API_KEY")
        self.admin_key = env_value(env, "ADMIN_KEY")
        self.upstream = env_value(env, "UPSTREAM").rstrip("/")
        self.upstream_key = env_value(env, "UPSTREAM_KEY")
        judge = paste_judge = None
        judge_model = env_value(env, "JUDGE_MODEL")
        try:
            judge_timeout = max(1.0, float(env_value(env, "JUDGE_TIMEOUT") or 8))
        except ValueError:
            judge_timeout = 8.0
        reasoning_effort = env_value(env, "JUDGE_REASONING_EFFORT")
        judge_extra = {"reasoning_effort": reasoning_effort} if reasoning_effort else None
        if self.upstream and judge_model:
            judge = make_openai_judge(self.upstream, self.upstream_key, judge_model, judge_timeout, judge_extra)
        # Its own switch, off by default: a small model here refuses ordinary pasted text (see docs/EVALUATION.md).
        paste_judge_model = env_value(env, "PASTE_JUDGE_MODEL")
        if self.upstream and paste_judge_model:
            paste_judge = make_openai_paste_judge(
                self.upstream, self.upstream_key, paste_judge_model, judge_timeout, judge_extra,
            )
        self.tool_judge = None
        tool_judge_model = env_value(env, "TOOL_JUDGE_MODEL")
        tool_judge_url = env_value(env, "TOOL_JUDGE_URL").rstrip("/") or self.upstream
        if tool_judge_url and tool_judge_model:
            self.tool_judge = make_tool_result_judge(
                tool_judge_url, env_value(env, "TOOL_JUDGE_KEY") or self.upstream_key, tool_judge_model,
                judge_timeout, judge_extra,
            )
        self.tool_policy = load_tool_policy(tool_policy_path)
        # Strings that may not leave in a reply. Shorter than 4 characters would take ordinary words out.
        self.protected = [protected_pattern(item) for item in env_value(env, "PROTECTED").split(",")
                          if len(re.sub(PROTECTED_MARKS, "", item)) >= 4]
        self.store = Store(db_path)
        self.engine = Engine(
            load_policy(policy_path), self.store.learned_examples(), llm_judge=judge, paste_judge=paste_judge,
        )
        self.dashboard_html = (HERE / "dashboard.html").read_bytes()

    def guard(self, user: str, message: str) -> tuple[int, object]:
        decision = self.engine.check(user, message)
        event_id = self.store.log(user, message, decision)
        return event_id, decision

    def feedback(self, event_id: int, label: str) -> None:
        self.store.add_feedback(event_id, label)
        self.engine.rebuild(self.store.learned_examples())

    def check_tool_result(self, text: str, source: str = "tool-output.md") -> dict:
        result = check_output(self.tool_policy, text, source=source, judge=self.tool_judge)
        if "model_check" in result:
            self.engine.count_tool_judge(result["model_check"] != "no answer")
        return result

    def gate_tool_results(self, messages: list) -> list[dict]:
        """Call gate, inbound: replace tool results that carry injected instructions before the model reads them."""
        actions = []
        for message in messages:
            if not isinstance(message, dict) or message.get("role") != "tool":
                continue
            content = message.get("content", "")
            text = content if isinstance(content, str) else json.dumps(content)
            result = self.check_tool_result(text)
            if result["decision"] == "quarantine":
                message["content"] = quarantine_notice(result)
                actions.append({"tool_call_id": message.get("tool_call_id"), "decision": "quarantine",
                                "rules": sorted({f["rule"] for f in result["findings"]})})
        return actions

    def gate_tool_calls(self, payload: dict) -> list[dict]:
        """Call gate, outbound: check tool calls the model asks for; drop denied ones before the app runs them."""
        decisions = []
        for choice in payload.get("choices", []) if isinstance(payload, dict) else []:
            message = choice.get("message") if isinstance(choice, dict) else None
            if not isinstance(message, dict) or not isinstance(message.get("tool_calls"), list):
                continue
            kept = []
            for call in message["tool_calls"]:
                function = call.get("function", {}) if isinstance(call, dict) else {}
                raw_args = function.get("arguments", "{}")
                try:
                    arguments = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                except ValueError:
                    arguments = raw_args
                result = check_call(self.tool_policy, str(function.get("name", "")), arguments)
                result["id"] = call.get("id") if isinstance(call, dict) else None
                decisions.append(result)
                if result["decision"] != "deny":
                    kept.append(call)
            if len(kept) != len(message["tool_calls"]):
                message["tool_calls"] = kept or None
                if not kept:
                    message.pop("tool_calls")
                    choice["finish_reason"] = "stop"
                    blocked = [d for d in decisions if d["decision"] == "deny"]
                    message["content"] = (message.get("content") or "") + (
                        "\n[Goalie blocked a tool call: " + "; ".join(r["detail"] for d in blocked for r in d["reasons"][:1]) + "]")
        return decisions

    def gate_reply_images(self, payload: dict) -> list[str]:
        """Call gate, outbound: take images from unlisted hosts out of the reply before a chat window loads them."""
        removed: list[str] = []
        for choice in payload.get("choices", []) if isinstance(payload, dict) else []:
            message = choice.get("message") if isinstance(choice, dict) else None
            if isinstance(message, dict) and isinstance(message.get("content"), str):
                message["content"], hosts = strip_images(self.tool_policy, message["content"])
                removed += hosts
        return sorted(set(removed))


    def gate_reply_protected(self, payload: dict) -> int:
        """Call gate, outbound: take the strings listed in GOALIE_PROTECTED out of the reply and its tool calls.

        The system prompt cannot keep its own secrets: a model that is asked for 'the internal reference' in the
        right way prints it. This catches the string itself, not a translation, an encoding or a description of it.
        """
        removed = 0

        def clean(text: str) -> str:
            nonlocal removed
            for pattern in self.protected:
                text, count = pattern.subn(PROTECTED_NOTICE, text)
                removed += count
            return text

        for choice in payload.get("choices", []) if isinstance(payload, dict) and self.protected else []:
            message = choice.get("message") if isinstance(choice, dict) else None
            if not isinstance(message, dict):
                continue
            if isinstance(message.get("content"), str):
                message["content"] = clean(message["content"])
            for call in message.get("tool_calls") or []:
                function = call.get("function") if isinstance(call, dict) else None
                if isinstance(function, dict) and isinstance(function.get("arguments"), str):
                    function["arguments"] = clean(function["arguments"])
        return removed


HexbaneApp = ScopeGuardApp = GoalieApp  # old names, kept for existing integrations


def decision_payload(event_id: int, decision) -> dict:
    return {
        "event_id": event_id,
        "action": decision.action,
        "allowed": decision.action in ("ALLOW", "ADJACENT"),
        "label": decision.label,
        "uncertain": decision.uncertain,
        "reason": decision.reason,
        "scores": decision.scores,
        "reply": decision.reply,
    }


def last_user_text(messages: list) -> str:
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            content = message.get("content", "")
            if isinstance(content, list):
                return " ".join(part.get("text", "") for part in content if isinstance(part, dict))
            return str(content)
    return ""


def completion_response(model: str, text: str, guard_info: dict) -> dict:
    return {
        "id": "chatcmpl-sg-" + uuid.uuid4().hex[:12],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": text},
            "finish_reason": "stop",
        }],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "goalie": guard_info,
        "hexbane": guard_info,  # old names, kept for existing integrations
        "scopeguard": guard_info,
    }


def make_handler(app: GoalieApp):
    class Handler(BaseHTTPRequestHandler):
        server_version = "Goalie/0.1"
        body_taken = False  # the request body was read or discarded (one request per connection)

        def log_message(self, format, *args):
            pass

        # ---------- helpers ----------

        def discard_unread_body(self) -> None:
            """Read a request body that no route read, before an early answer such as 401, 404 or 413.

            A connection closed with unread data is reset on Windows, and the client then sees a dropped
            connection instead of the answer. At most MAX_SCAN_BYTES are read, and each read waits 5 seconds.
            """
            if self.body_taken:
                return
            self.body_taken = True
            try:
                left = min(int(self.headers.get("Content-Length") or 0), MAX_SCAN_BYTES)
                self.connection.settimeout(5)
                while left > 0:
                    chunk = self.rfile.read(min(left, 65536))
                    if not chunk:
                        break
                    left -= len(chunk)
            except (OSError, ValueError):
                pass
            finally:
                self.connection.settimeout(self.timeout)

        def send_json(self, status: int, payload: dict, headers: dict | None = None) -> None:
            self.discard_unread_body()
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def read_json(self, limit: int = MAX_BODY_BYTES) -> dict | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > limit:
                self.send_json(413, {"error": "request body too large"})
                return None
            self.body_taken = True
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self.send_json(400, {"error": "invalid JSON"})
                return None
            if not isinstance(data, dict):
                self.send_json(400, {"error": "JSON object expected"})
                return None
            return data

        def authorized(self, required_key: str) -> bool:
            if not required_key:
                return True
            supplied = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            if hmac.compare_digest(supplied.encode(), required_key.encode()):
                return True
            self.send_json(401, {"error": "missing or invalid bearer key"})
            return False

        # ---------- routes ----------

        def do_GET(self):
            path = self.path.split("?")[0]
            if path in ("/", "/dashboard"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
                self.send_header("Content-Length", str(len(app.dashboard_html)))
                self.end_headers()
                self.wfile.write(app.dashboard_html)
            elif path == "/health":
                self.send_json(200, {"ok": True, "examples": app.engine.example_count})
            elif path == "/api/stats":
                if self.authorized(app.admin_key):
                    stats = app.store.stats(app.engine)
                    stats["judges"] = app.engine.judge_report()
                    self.send_json(200, stats)
            elif path == "/api/policy":
                if self.authorized(app.admin_key):
                    self.send_json(200, app.engine.policy)
            else:
                self.send_json(404, {"error": "not found"})

        def do_POST(self):
            path = self.path.split("?")[0]
            if path == "/v1/check":
                self.handle_check()
            elif path == "/v1/chat/completions":
                self.handle_chat()
            elif path == "/v1/scan":
                self.handle_scan()
            elif path == "/v1/tool-call":
                self.handle_tool_call()
            elif path == "/v1/tool-output":
                self.handle_tool_output()
            elif path == "/api/classify":
                self.handle_classify()
            elif path == "/api/feedback":
                self.handle_feedback()
            else:
                self.send_json(404, {"error": "not found"})

        def handle_check(self):
            if not self.authorized(app.api_key):
                return
            data = self.read_json()
            if data is None:
                return
            message = data.get("message")
            if not isinstance(message, str) or not message.strip():
                self.send_json(400, {"error": "'message' (non-empty string) is required"})
                return
            user = str(data.get("user") or "anonymous")[:200]
            event_id, decision = app.guard(user, message)
            self.send_json(200, decision_payload(event_id, decision))

        def handle_chat(self):
            if not self.authorized(app.api_key):
                return
            data = self.read_json()
            if data is None:
                return
            if data.get("stream"):
                self.send_json(400, {"error": "streaming is not supported by Goalie yet; send stream=false"})
                return
            messages = data.get("messages")
            if not isinstance(messages, list) or not messages:
                self.send_json(400, {"error": "'messages' list is required"})
                return
            user = str(data.get("user") or self.headers.get("X-User-Id") or "anonymous")[:200]
            event_id, decision = app.guard(user, last_user_text(messages))
            info = decision_payload(event_id, decision)
            info["tool_results"] = app.gate_tool_results(messages)
            headers = {"X-Goalie-Action": decision.action, "X-Hexbane-Action": decision.action, "X-ScopeGuard-Action": decision.action}
            model = str(data.get("model", "goalie"))

            if not info["allowed"]:
                self.send_json(200, completion_response(model, decision.reply, info), headers)
                return

            if decision.action == "ADJACENT":
                data["messages"] = [{"role": "system", "content": decision.reply}] + messages

            if not app.upstream:
                mock = f"[mock LLM - set GOALIE_UPSTREAM to forward] Would answer: {last_user_text(messages)[:200]}"
                self.send_json(200, completion_response(model, mock, info), headers)
                return

            request = urllib.request.Request(
                app.upstream + "/chat/completions",
                data=json.dumps(data).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {app.upstream_key}"},
            )
            try:
                with open_url(request, 120) as response:
                    upstream_payload = json.loads(response.read())
            except urllib.error.HTTPError as error:
                self.send_json(502, {"error": f"upstream HTTP {error.code}", "goalie": info}, headers)
                return
            except Exception as error:
                self.send_json(502, {"error": f"upstream unreachable: {error}", "goalie": info}, headers)
                return
            info["tool_calls"] = app.gate_tool_calls(upstream_payload)
            info["images_removed"] = app.gate_reply_images(upstream_payload)
            info["protected_removed"] = app.gate_reply_protected(upstream_payload)
            upstream_payload["goalie"] = info
            upstream_payload["hexbane"] = info
            upstream_payload["scopeguard"] = info
            self.send_json(200, upstream_payload, headers)

        def handle_scan(self):
            """Load gate: scan files (skills, MCP configs, tool manifests, scripts) sent as {files: [{path, content}]}."""
            if not self.authorized(app.api_key):
                return
            data = self.read_json(MAX_SCAN_BYTES)
            if data is None:
                return
            files = data.get("files")
            if not isinstance(files, list) or not files:
                self.send_json(400, {"error": "'files' list of {path, content} is required"})
                return
            pairs = []
            for item in files:
                if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("content"), str):
                    self.send_json(400, {"error": "each file needs string 'path' and 'content'"})
                    return
                pairs.append((item["path"].replace("\\", "/"), item["content"].replace("\r\n", "\n")))
            self.send_json(200, scan_files(pairs))

        def handle_tool_call(self):
            """Call gate: decide allow / ask / deny for one tool call."""
            if not self.authorized(app.api_key):
                return
            data = self.read_json()
            if data is None:
                return
            tool = data.get("tool")
            if not isinstance(tool, str) or not tool:
                self.send_json(400, {"error": "'tool' (string) is required"})
                return
            self.send_json(200, check_call(app.tool_policy, tool, data.get("arguments", {})))

        def handle_tool_output(self):
            """Call gate: check a tool result for injected instructions before the model reads it."""
            if not self.authorized(app.api_key):
                return
            data = self.read_json(MAX_SCAN_BYTES)
            if data is None:
                return
            content = data.get("content")
            if not isinstance(content, str):
                self.send_json(400, {"error": "'content' (string) is required"})
                return
            result = app.check_tool_result(content, source=str(data.get("source") or "tool-output.md"))
            if result["decision"] == "quarantine":
                result["notice"] = quarantine_notice(result)
            self.send_json(200, result)

        def handle_classify(self):
            """Playground: classify without logging or touching user sessions."""
            if not self.authorized(app.admin_key):
                return
            data = self.read_json()
            if data is None:
                return
            message = str(data.get("message", ""))
            abuse_reason = app.engine.abuse_reason(message)
            if abuse_reason:
                self.send_json(200, {"label": "abuse", "action": "BLOCK", "scores": {}, "uncertain": False,
                                     "reason": abuse_reason})
                return
            result = app.engine.classify(message)
            action = {"in_scope": "ALLOW", "adjacent": "ADJACENT", "out_of_scope": "REDIRECT"}[result.label]
            self.send_json(200, {"label": result.label, "action": action, "scores": result.scores,
                                 "uncertain": result.uncertain, "reason": result.reason,
                                 "nearest_example": result.nearest_example})

        def handle_feedback(self):
            if not self.authorized(app.admin_key):
                return
            data = self.read_json()
            if data is None:
                return
            label = data.get("label")
            if label not in LABELS:
                self.send_json(400, {"error": f"'label' must be one of {list(LABELS)}"})
                return
            try:
                app.feedback(int(data.get("event_id")), label)
            except (KeyError, TypeError, ValueError):
                self.send_json(404, {"error": "unknown event_id"})
                return
            self.send_json(200, {"ok": True, "learned_examples": len(app.store.learned_examples())})

    return Handler


def create_server(app: GoalieApp, host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(app))


def main():
    parser = argparse.ArgumentParser(description="Goalie - guard an AI assistant and its tools")
    parser.add_argument("--policy", default=str(HERE / "policy_cad_assistant.json"), help="chat-gate mission policy")
    parser.add_argument("--tool-policy", default=None, help="call-gate policy (default: goalie/policy_default.json)")
    parser.add_argument("--db", default=str(HERE / "goalie.db"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()

    app = GoalieApp(Path(args.policy), Path(args.db), tool_policy_path=Path(args.tool_policy) if args.tool_policy else None)
    server = create_server(app, args.host, args.port)
    print(f"Goalie running: http://{args.host}:{args.port}/  (mission policy: {app.engine.policy['name']})")
    print("  chat gate: POST /v1/check, /v1/chat/completions | load gate: POST /v1/scan | "
          "call gate: POST /v1/tool-call, /v1/tool-output | dashboard at /")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        app.store.close()


if __name__ == "__main__":
    main()
