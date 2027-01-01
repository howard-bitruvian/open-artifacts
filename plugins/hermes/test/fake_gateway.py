"""The plugin in a fake Hermes gateway, against a real daemon (OPEN_ARTIFACTS_HOME and OPEN_ARTIFACTS_CLI from the test).

A fake plugin context records register_tool / register_hook / inject_message, as Hermes's PluginContext does. One line
per step on stdout; the first failure exits non-zero.

  routing    only the owner's words reach inject_message; a collaborator, the system or no sender answers failed
  failed-call a tool call that fails (error answer, bridge gone, timeout) is sent once, and what its attach took from
              the inbox goes back with inbox.return, or, with the bridge gone, is kept for the next call's result
  register   three tools in the open_artifacts toolset and the three hooks; in the "gateway" the bridge comes up
  tools      quickstart (attaches the session), then publish: an artifact this session owns
  live       the page's Ask (artifacts.ask) -> wake.deliver -> inject_message(user, session_key) -> via live
  inbox      the host refuses -> failed -> it waits in the inbox; the next turn's pre_llm_call hands it over as data
"""
import importlib.util
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PLUGIN = Path(__file__).resolve().parent.parent
SESSION = "agent:main:test:dm:1"
WORK = Path(os.environ["OA_TEST_WORK"])


def say(*words):
    print(*words, flush=True)


def fail(message):
    say("FAIL", message)
    sys.exit(1)


class FakeManager:
    _cli_ref = None
    has_gateway_message_injector = True


class FakeCtx:
    def __init__(self):
        self._manager = FakeManager()
        self.tools, self.hooks, self.injected, self.unload = {}, {}, [], []
        self.allow = True

    def register_tool(self, name, toolset, schema, handler, **_kw):
        self.tools[name] = (toolset, schema, handler)

    def register_hook(self, name, callback, **_kw):
        self.hooks.setdefault(name, []).append(callback)

    def inject_message(self, content, role="user", *, session_key=None, origin=None):
        self.injected.append({"content": content, "role": role, "session_key": session_key})
        return self.allow

    def session_cwd(self):
        return str(WORK)

    def on_unload(self, callback):
        self.unload.append(callback)


def load():
    spec = importlib.util.spec_from_file_location("open_artifacts_hermes", PLUGIN / "__init__.py",
                                                  submodule_search_locations=[str(PLUGIN)])
    module = importlib.util.module_from_spec(spec)
    sys.modules["open_artifacts_hermes"] = module
    spec.loader.exec_module(module)
    return module


def daemon_state():
    return json.loads((Path(os.environ["OPEN_ARTIFACTS_HOME"]) / "daemon.json").read_text())


def daemon_api(name, body):
    state = daemon_state()
    request = urllib.request.Request(state["url"] + "/api/open-artifacts." + name, data=json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + state["token"], "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read())


def raw_post(url, body, headers):
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def mint_browser_cookie(state):
    status, minted = raw_post(
        state["url"] + "/api/open-artifacts.local.ticket",
        {"next": "/"},
        {"Authorization": "Bearer " + state["token"], "Content-Type": "application/json"},
    )
    if status != 200 or not minted.get("ticket"):
        fail("local.ticket failed: %s %s" % (status, minted))

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_a, **_kw):
            return None

    # The ticket is the secret, so it rides the URL fragment and is never sent in a request line; the daemon's redeem
    # page reads the fragment and posts it back. Post it the same way the page would, then read the oa-local cookie.
    form = urllib.parse.urlencode({"ticket": minted["ticket"], "next": "/"}).encode()
    request = urllib.request.Request(
        state["url"] + "/__open-artifacts/auth",
        data=form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": state["url"],
            "Sec-Fetch-Site": "same-origin",
        },
    )
    opener = urllib.request.build_opener(NoRedirect)
    try:
        opener.open(request, timeout=30)
        fail("expected 303 from /__open-artifacts/auth")
    except urllib.error.HTTPError as err:
        if err.code != 303:
            fail("unexpected auth status: %s" % err.code)
        set_cookie = err.headers.get("Set-Cookie") or ""
        pair = set_cookie.split(";", 1)[0].strip()
        if not pair.startswith("oa-local="):
            fail("missing oa-local cookie: %r" % (set_cookie,))
        return pair


def until(check, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        value = check()
        if value:
            return value
        time.sleep(0.05)
    return None


def main():
    module = load()

    # routing: an adapter on its own, nothing spawned
    ctx = FakeCtx()
    adapter = module.Adapter(ctx, data_dir=WORK / "routing")
    for sender, want in (({"kind": "owner"}, "delivered"), ({"kind": "collaborator", "name": "Ann", "role": "comment"}, "failed"),
                         ({"kind": "system"}, "failed"), (None, "failed")):
        source = {"reason": "comment", **({"from": sender} if sender else {})}
        got = adapter.on_wake({"session": "s1", "text": "hi", "source": source})["status"]
        if got != want:
            fail("routing %s: %s" % (sender, got))
    if [i["role"] for i in ctx.injected] != ["user"] or ctx.injected[0]["session_key"] != "s1":
        fail("routing: inject calls %s" % ctx.injected)
    say("routing ok")

    # failed call: what the attach took goes back to the inbox; the call is not sent twice
    class StubBridge:
        alive = True
        features = ["inbox.return"]
        hello_result = {"daemon": "stub"}

        def __init__(self, failure):
            self.calls, self.failure = [], failure

        def request(self, method, params=None, timeout=60.0):
            self.calls.append((method, params))
            if method == "session.attach":
                return {"inbox": [{"kind": "wake", "text": "waited", "at": "2026-01-01T00:00:00.000Z"}]}
            if method == "tools.call":
                raise self.failure
            return {"ok": True}

    for failure in (module.RpcError({"message": "no", "data": {"code": "invalid_argument"}}),
                    module.BridgeGone({"message": "gone", "data": {"code": "disconnected"}}),
                    TimeoutError("slow")):
        adapter = module.Adapter(FakeCtx(), data_dir=WORK / "stub")
        adapter.bridge = StubBridge(failure)
        out = json.loads(adapter.call_tool("Artifact", {"action": "publish"}, "s2", str(WORK)))
        methods = [m for m, _ in adapter.bridge.calls]
        returned = [p for m, p in adapter.bridge.calls if m == "inbox.return"]
        if "error" not in out or methods.count("tools.call") != 1 or len(returned) != 1 or \
                [m["text"] for m in returned[0]["messages"]] != ["waited"]:
            fail("failed call (%s): %s %s" % (type(failure).__name__, out, methods))
    # the bridge went away with the call: nothing can be put back now, so it is kept for the next call
    adapter = module.Adapter(FakeCtx(), data_dir=WORK / "stub2")
    class GoneBridge(StubBridge):
        """The bridge process ends during the call: not alive, and hello's features are gone with it."""
        @property
        def alive(self):
            return not any(m == "tools.call" for m, _ in self.calls)

        @property
        def features(self):
            return [] if not self.alive else ["inbox.return"]
    gone = GoneBridge(module.BridgeGone({"message": "gone", "data": {"code": "disconnected"}}))
    adapter.bridge = gone
    adapter._features = ["inbox.return"]
    json.loads(adapter.call_tool("Artifact", {"action": "publish"}, "s3", str(WORK)))
    if [m["text"] for m in adapter.leftovers.get("s3", [])] != ["waited"]:
        fail("bridge gone: not kept %s" % adapter.leftovers)

    class OkBridge(StubBridge):
        def request(self, method, params=None, timeout=60.0):
            self.calls.append((method, params))
            return {"inbox": []} if method == "session.attach" else {"content": [], "messages": ["new"]}
    adapter.bridge = OkBridge(None)
    adapter.attached.discard("s3")
    out = json.loads(adapter.call_tool("Artifact", {"action": "list"}, "s3", str(WORK)))
    if out.get("messages") != ["waited", "new"] or adapter.leftovers.get("s3"):
        fail("bridge back: kept message not handed over %s" % out)
    # another thread attaches the same session between this call's two looks at `attached`: the call still goes out
    adapter = module.Adapter(FakeCtx(), data_dir=WORK / "race")
    adapter.bridge = OkBridge(None)
    real_lock = adapter._lock

    class RacingLock:
        fired = False

        def __enter__(self):
            return real_lock.__enter__()

        def __exit__(self, *exc):
            out = real_lock.__exit__(*exc)
            if not RacingLock.fired:
                RacingLock.fired = True
                with real_lock:
                    adapter.attached.add("s4")
            return out
    adapter._lock = RacingLock()
    out = json.loads(adapter.call_tool("Artifact", {"action": "list"}, "s4", str(WORK)))
    if "error" in out or [m for m, _ in adapter.bridge.calls].count("tools.call") != 1:
        fail("attach race: %s" % out)
    say("failed-call ok")

    # register
    ctx = FakeCtx()
    module.register(ctx)
    if sorted(ctx.tools) != ["Artifact", "ArtifactComments", "ArtifactData"] or {t[0] for t in ctx.tools.values()} != {"open_artifacts"}:
        fail("register: tools %s" % sorted(ctx.tools))
    if sorted(ctx.hooks) != ["on_session_end", "post_tool_call", "pre_llm_call"]:
        fail("register: hooks %s" % sorted(ctx.hooks))
    adapter = module._ADAPTER
    if not until(lambda: adapter.bridge.alive, 60):
        fail("register: the bridge did not come up")
    say("register ok daemon=%s inbox.return=%s" % (adapter.bridge.hello_result.get("daemon"), "inbox.return" in adapter.bridge.features))

    def tool(name, args):
        return json.loads(ctx.tools[name][2](args, session_id=SESSION))

    quick = tool("Artifact", {"action": "quickstart", "type": "note"})
    if quick.get("error") or not quick.get("create"):
        fail("quickstart: %s" % json.dumps(quick)[:300])
    made = tool("Artifact", dict(quick["create"], title="Hello from Hermes", open="never", folder=str(WORK / "hello")))
    if made.get("error") or not made.get("url"):
        fail("publish: %s" % json.dumps(made)[:300])
    artifact = made["url"].rsplit("/", 1)[-1]
    say("tools ok attached=%s" % (SESSION in adapter.attached))

    # auth-guard: forged Origin and lower-privilege agentToken cannot trigger owner wakes into Hermes;
    # a real owner browser session cookie minted via local.ticket -> /__open-artifacts/auth succeeds.
    state = daemon_state()
    ask_url = state["url"] + "/api/open-artifacts.artifacts.ask"
    before = len(ctx.injected)
    forged_status, _ = raw_post(
        ask_url,
        {"id": artifact, "text": "Forged loopback prompt injection"},
        {"Content-Type": "application/json", "Origin": state["url"]},
    )
    if forged_status != 403:
        fail("auth-guard: forged origin returned %s" % forged_status)
    agent_status, _ = raw_post(
        ask_url,
        {"id": artifact, "text": "Agent token impersonating owner"},
        {"Content-Type": "application/json", "Authorization": "Bearer " + state["agentToken"]},
    )
    if agent_status != 403:
        fail("auth-guard: agentToken returned %s" % agent_status)
    time.sleep(0.15)
    if len(ctx.injected) != before:
        fail("auth-guard: blocked ask still injected %s" % ctx.injected[before:])
    browser_cookie = mint_browser_cookie(state)
    browser_status, answer = raw_post(
        ask_url,
        {"id": artifact, "text": "Make the title bigger"},
        {"Content-Type": "application/json", "Origin": state["url"], "Cookie": browser_cookie},
    )
    if browser_status != 200 or not until(lambda: len(ctx.injected) > before, 15):
        fail("live: browser ask failed (%s %s)" % (browser_status, answer))
    injected = ctx.injected[-1]
    if answer.get("via") != "live" or injected["role"] != "user" or injected["session_key"] != SESSION:
        fail("live: %s %s" % (answer, injected))
    say("auth-guard ok")
    say("live ok via=%s" % answer["via"])

    # wrote-scope: post_tool_call ignores unrelated edits outside artifact roots and reports edits inside the artifact
    wrote_calls = []
    orig_notify = adapter.bridge.notify_async

    def capture_notify(method, params=None):
        if method == "agent.wrote":
            wrote_calls.append(params)
        return orig_notify(method, params)

    adapter.bridge.notify_async = capture_notify
    try:
        unrelated = WORK / "unrelated-secret.env"
        unrelated.write_text("SECRET=1\n")
        ctx.hooks["post_tool_call"][0](tool_name="write_file", args={"path": str(unrelated)}, session_id=SESSION)
        if wrote_calls:
            fail("wrote-scope: reported unrelated file %s" % wrote_calls)
        inside_file = Path(made["root"]) / "note.html"
        inside_file.write_text("<p>hi</p>\n")
        ctx.hooks["post_tool_call"][0](tool_name="write_file", args={"path": str(inside_file)}, session_id=SESSION)
        if len(wrote_calls) != 1 or wrote_calls[0]["paths"] != [os.path.realpath(str(inside_file))]:
            fail("wrote-scope: expected artifact edit, got %s" % wrote_calls)
    finally:
        adapter.bridge.notify_async = orig_notify
    say("wrote-scope ok")

    ctx.allow = False
    time.sleep(0.2)
    answer = daemon_api("artifacts.ask", {"id": artifact, "text": "Second request, while the host refuses"})
    if answer.get("via") != "inbox":
        fail("inbox: %s" % answer)
    ctx.allow = True
    notice = ctx.hooks["pre_llm_call"][0](session_id=SESSION)
    text = (notice or {}).get("context", "")
    if "Second request" not in text or not text.startswith("[Open Artifacts:"):
        fail("inbox: pre_llm_call gave %r" % (notice,))
    if ctx.hooks["pre_llm_call"][0](session_id=SESSION):
        fail("inbox: handed over twice")
    say("inbox ok")

    for callback in ctx.unload:
        callback()
    say("PASS")


if __name__ == "__main__":
    main()
