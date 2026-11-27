"""Native wire contracts exercised through the public router, entirely over MockTransport."""

import json
import sqlite3
import traceback
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import httpx
from cryptography.fernet import Fernet

from core.llm import (
    EndpointStore,
    FailoverGroup,
    FailoverRouter,
    NonRetryableProviderError,
    NormalizedRequest,
    ProviderEndpoint,
    RetryableProviderError,
    register_wire_adapter,
)
from core.llm.adapters.openai_chat import ChatAdapter


SECRET = "sk-test-secret-9999"
CACHE = {"type": "ephemeral", "ttl": "1h"}
TOOL = {
    "type": "function",
    "function": {
        "name": "find",
        "description": "Find a file",
        "parameters": {"type": "object", "properties": {"q": {"type": "string"}}},
    },
    "cache_control": CACHE,
}
CALL = {
    "id": "c1",
    "type": "function",
    "function": {"name": "find", "arguments": '{"q":"a"}'},
}
BLOCKS = [
    {"type": "thinking", "thinking": "plan", "signature": "sig"},
    {"type": "redacted_thinking", "data": "opaque"},
    {"type": "text", "text": "hello"},
    {"type": "tool_use", "id": "c1", "name": "find", "input": {"q": "a"}},
]
GEMINI_PARTS = [
    {"text": "plan", "thought": True},
    {"text": "hello"},
    {"functionCall": {"name": "find", "args": {"q": "a"}}, "thoughtSignature": "sig"},
]
RESP_ITEMS = [
    {
        "type": "reasoning",
        "id": "rs1",
        "summary": [{"type": "summary_text", "text": "plan"}],
        "encrypted_content": "encrypted",
    },
    {"type": "message", "content": [{"type": "output_text", "text": "hello"}]},
    {
        "type": "function_call",
        "id": "fc1",
        "call_id": "c1",
        "name": "find",
        "arguments": '{"q":"a"}',
    },
]
BODIES = {
    "openai_chat": {
        "choices": [
            {
                "message": {
                    "content": "hello",
                    "reasoning_content": "plan",
                    "tool_calls": [CALL],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 7, "completion_tokens": 4, "total_tokens": 11},
    },
    "openai_responses": {
        "output": RESP_ITEMS,
        "status": "completed",
        "usage": {"input_tokens": 7, "output_tokens": 4},
    },
    "anthropic": {
        "content": BLOCKS,
        "stop_reason": "tool_use",
        "usage": {
            "input_tokens": 4,
            "cache_creation_input_tokens": 1,
            "cache_read_input_tokens": 2,
            "output_tokens": 4,
        },
    },
    "gemini": {
        "candidates": [{"content": {"parts": GEMINI_PARTS}, "finishReason": "STOP"}],
        "usageMetadata": {
            "promptTokenCount": 7,
            "candidatesTokenCount": 3,
            "thoughtsTokenCount": 1,
            "totalTokenCount": 11,
        },
    },
}
PATHS = {
    "openai_chat": "/v1/chat/completions",
    "openai_responses": "/v1/responses",
    "anthropic": "/v1/messages",
    "gemini": "/v1beta/models/model:generateContent",
}
REQUEST = NormalizedRequest(
    [
        {
            "role": "system",
            "content": [{"type": "text", "text": "stable", "cache_control": CACHE}],
        },
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "find", "cache_control": CACHE},
                {
                    "type": "image_url",
                    "image_url": {"url": "data:image/png;base64,AQ=="},
                },
            ],
        },
    ],
    [TOOL],
    max_tokens=64,
)


def endpoint(style, name="first", **kwargs):
    return ProviderEndpoint(
        name, name, style, f"https://{name}.invalid", "model", **kwargs
    )


def sse(frames):
    return httpx.Response(
        200,
        headers={"Content-Type": "text/event-stream"},
        text=": ping\r\n\r\n"
        + "".join(
            f"data: {json.dumps(frame) if frame != '[DONE]' else frame}\r\n\r\n"
            for frame in frames
        ),
    )


def streams(style):
    if style == "openai_chat":

        def chunk(delta, finish=None):
            return {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

        return [
            chunk({"reasoning_content": "plan"}),
            chunk({"content": "hello"}),
            chunk(
                {
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "c1",
                            "function": {"name": "find", "arguments": '{"q":'},
                        }
                    ]
                }
            ),
            chunk(
                {"tool_calls": [{"index": 0, "function": {"arguments": '"a"}'}}]},
                "tool_calls",
            ),
            {"choices": [], "usage": BODIES[style]["usage"]},
            "[DONE]",
        ]
    if style == "openai_responses":
        return [
            {"type": "response.reasoning_summary_text.delta", "delta": "plan"},
            {"type": "response.output_text.delta", "delta": "hello"},
            {"type": "response.function_call_arguments.delta", "delta": '{"q":"a"}'},
            {"type": "response.completed", "response": BODIES[style]},
        ]
    if style == "gemini":
        frames = [{"candidates": [{"content": {"parts": [p]}}]} for p in GEMINI_PARTS]
        frames[-1]["candidates"][0]["finishReason"] = "STOP"
        frames.append({"usageMetadata": BODIES[style]["usageMetadata"]})
        return frames
    usage = {**BODIES[style]["usage"], "output_tokens": 0}
    frames = [{"type": "message_start", "message": {"content": [], "usage": usage}}]
    for i, (block, deltas) in enumerate(
        [
            (
                {"type": "thinking", "thinking": "", "signature": ""},
                [
                    {"type": "thinking_delta", "thinking": "plan"},
                    {"type": "signature_delta", "signature": "sig"},
                ],
            ),
            (BLOCKS[1], []),
            ({"type": "text", "text": ""}, [{"type": "text_delta", "text": "hello"}]),
            (
                {**BLOCKS[3], "input": {}},
                [
                    {"type": "input_json_delta", "partial_json": '{"q":'},
                    {"type": "input_json_delta", "partial_json": '"a"}'},
                ],
            ),
        ]
    ):
        frames.append(
            {"type": "content_block_start", "index": i, "content_block": block}
        )
        frames.extend(
            {"type": "content_block_delta", "index": i, "delta": delta}
            for delta in deltas
        )
        frames.append({"type": "content_block_stop", "index": i})
    return frames + [
        {
            "type": "message_delta",
            "delta": {"stop_reason": "tool_use"},
            "usage": {"output_tokens": 4},
        },
        {"type": "message_stop"},
    ]


class FourWireTests(TestCase):
    def setUp(self):
        self.store = EndpointStore()
        self.addCleanup(self.store.close)
        self.now = 1.0

    def configure(self, *endpoints):
        for ep in endpoints:
            self.store.put_endpoint(ep, api_key=SECRET)
        self.store.put_group(FailoverGroup("main", [(ep.id, "") for ep in endpoints]))

    def router(self, handle):
        client = httpx.Client(transport=httpx.MockTransport(handle))
        self.addCleanup(client.close)
        return FailoverRouter(self.store, client, clock=lambda: self.now)

    def test_all_wires_and_tool_result_replay(self):
        for style, path in PATHS.items():
            for stream in (False, True):
                with self.subTest(style=style, stream=stream):
                    seen = []

                    def handle(request):
                        seen.append((request, json.loads(request.content)))
                        return (
                            sse(streams(style))
                            if stream and len(seen) == 1
                            else httpx.Response(200, json=BODIES[style])
                        )

                    self.configure(endpoint(style, extra_headers={"X-Custom": "tag"}))
                    router = self.router(handle)
                    if stream:
                        events = list(router.stream("main", REQUEST))
                        self.assertEqual(
                            [(e.type, e.text) for e in events[:-1]],
                            [("reasoning", "plan"), ("text", "hello")],
                        )
                        self.assertEqual(events[-1].type, "done")
                        reply = events[-1].response
                    else:
                        reply = router.complete("main", REQUEST)
                    self.assertEqual(
                        (reply.content, reply.reasoning, reply.finish_reason),
                        ("hello", "plan", "tool_calls"),
                    )
                    self.assertEqual(
                        (
                            reply.usage.input_tokens,
                            reply.usage.output_tokens,
                            reply.usage.total_tokens,
                        ),
                        (7, 4, 11),
                    )
                    (call,) = reply.tool_calls
                    self.assertEqual(
                        (
                            call["function"]["name"],
                            json.loads(call["function"]["arguments"]),
                        ),
                        ("find", {"q": "a"}),
                    )
                    result = {
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "content": "found",
                    }
                    router.complete(
                        "main",
                        replace(
                            REQUEST,
                            messages=[*REQUEST.messages, reply.to_message(), result],
                        ),
                    )
                    (req, first), (_, follow) = seen
                    if style == "gemini" and stream:
                        path_used = path.replace(
                            ":generateContent", ":streamGenerateContent"
                        )
                        self.assertEqual(req.url.query, b"alt=sse")
                    else:
                        path_used = path
                    self.assertEqual(req.url.path, path_used)
                    self.assertEqual(req.headers["X-Custom"], "tag")
                    if style == "anthropic":
                        self.assertEqual(req.headers["x-api-key"], SECRET)
                        self.assertEqual(
                            first["system"], REQUEST.messages[0]["content"]
                        )
                        self.assertEqual(
                            first["messages"][0]["content"][0]["cache_control"], CACHE
                        )
                        self.assertEqual(first["tools"][0]["cache_control"], CACHE)
                        self.assertEqual(follow["messages"][-2]["content"], BLOCKS)
                        self.assertEqual(
                            follow["messages"][-1]["content"][0]["tool_use_id"],
                            call["id"],
                        )
                    elif style == "gemini":
                        self.assertEqual(req.headers["x-goog-api-key"], SECRET)
                        self.assertEqual(
                            first["systemInstruction"]["parts"], [{"text": "stable"}]
                        )
                        self.assertEqual(
                            first["contents"][0]["parts"][1]["inlineData"],
                            {"mimeType": "image/png", "data": "AQ=="},
                        )
                        self.assertEqual(
                            first["tools"][0]["functionDeclarations"][0]["name"], "find"
                        )
                        self.assertEqual(follow["contents"][-2]["parts"], GEMINI_PARTS)
                        self.assertEqual(
                            follow["contents"][-1]["parts"],
                            [
                                {
                                    "functionResponse": {
                                        "name": "find",
                                        "response": {"output": "found"},
                                    }
                                }
                            ],
                        )
                    elif style == "openai_responses":
                        self.assertEqual(
                            req.headers["Authorization"], "Bearer " + SECRET
                        )
                        self.assertEqual(first["tools"][0]["name"], "find")
                        self.assertIn(RESP_ITEMS[0], follow["input"])
                        self.assertEqual(
                            follow["input"][-1],
                            {
                                "type": "function_call_output",
                                "call_id": "c1",
                                "output": "found",
                            },
                        )
                    else:
                        self.assertEqual(
                            req.headers["Authorization"], "Bearer " + SECRET
                        )
                        self.assertEqual(
                            follow["messages"][-2]["tool_calls"][0]["id"], "c1"
                        )
                        self.assertEqual(follow["messages"][-1], result)
                        self.assertIn("function", first["tools"][0])

    def test_retryable_failures_cooldown_and_recovery(self):
        for failure in [
            429,
            500,
            502,
            503,
            504,
            httpx.ConnectError,
            httpx.ReadTimeout,
            httpx.ConnectTimeout,
        ]:
            with self.subTest(failure=failure):
                self.configure(endpoint("openai_chat"), endpoint("gemini", "second"))
                seen = []

                def handle(req):
                    seen.append(req.url.host)
                    if len(seen) == 1:
                        if isinstance(failure, int):
                            return httpx.Response(failure, text=SECRET)
                        raise failure(SECRET, request=req)
                    style = (
                        "gemini" if req.url.host == "second.invalid" else "openai_chat"
                    )
                    return httpx.Response(200, json=BODIES[style])

                router = self.router(handle)
                for advance in (0, 59, 1):
                    self.now += advance
                    self.assertEqual(router.complete("main", REQUEST).content, "hello")
                self.assertEqual(
                    seen,
                    [
                        "first.invalid",
                        "second.invalid",
                        "second.invalid",
                        "first.invalid",
                    ],
                )

    def test_400_stops_and_health_check_is_safe(self):
        self.configure(endpoint("openai_chat"), endpoint("openai_chat", "second"))
        seen = []

        def handle(req):
            seen.append(req.url.host)
            return httpx.Response(400, text="Authorization: Bearer " + SECRET)

        router = self.router(handle)
        with self.assertRaises(NonRetryableProviderError) as caught:
            router.complete("main", REQUEST)
        self.assertEqual(caught.exception.status_code, 400)
        self.assertNotIn(SECRET, "".join(traceback.format_exception(caught.exception)))
        self.assertEqual(seen, ["first.invalid"])
        probe = router.test_endpoint("first")
        self.assertEqual(set(probe), {"ok", "wire_style", "latency_ms", "error"})
        self.assertFalse(probe["ok"])
        self.assertNotIn(SECRET, json.dumps(probe))
        self.assertNotIn("Authorization", json.dumps(probe))
        self.assertFalse(router.test_endpoint("missing")["ok"])

    def test_stream_disconnect_never_repeats_visible_output(self):
        self.configure(endpoint("openai_chat"), endpoint("openai_chat", "second"))
        seen = []

        def handle(req):
            seen.append(req.url.host)
            if req.url.host == "first.invalid":
                return sse([{"choices": [{"delta": {"content": "partial"}}]}])
            return sse(streams("openai_chat"))

        router = self.router(handle)
        events = router.stream("main", REQUEST)
        self.assertEqual(next(events).text, "partial")
        with self.assertRaises(RetryableProviderError):
            next(events)
        self.assertEqual(seen, ["first.invalid"])
        self.assertEqual(
            list(router.stream("main", REQUEST))[-1].response.content, "hello"
        )
        self.assertEqual(seen[-1], "second.invalid")

    def test_stream_retries_before_output_and_handles_sse_errors(self):
        self.configure(endpoint("anthropic"), endpoint("gemini", "second"))
        responses = iter(
            [
                sse(
                    [
                        {
                            "type": "error",
                            "error": {"type": "overloaded_error", "message": SECRET},
                        }
                    ]
                ),
                sse(streams("gemini")),
            ]
        )
        router = self.router(lambda req: next(responses))
        self.assertEqual(
            list(router.stream("main", REQUEST))[-1].response.reasoning, "plan"
        )

    def test_bearer_custom_base_and_registered_wire(self):
        class CustomChat(ChatAdapter):
            pass

        register_wire_adapter("custom-test-wire", CustomChat)
        disabled = endpoint("openai_chat", enabled=False)
        custom = replace(
            endpoint("custom-test-wire", "second"),
            base_url="https://second.invalid/proxy/v1/",
        )
        self.configure(disabled, custom)
        paths = []

        def handle(req):
            paths.append(req.url.path)
            self.assertEqual(req.headers["Authorization"], "Bearer " + SECRET)
            self.assertNotIn("x-api-key", req.headers)
            if req.url.path.endswith("messages"):
                self.assertEqual(json.loads(req.content)["model"], "probe-model")
                return httpx.Response(200, json=BODIES["anthropic"])
            return httpx.Response(200, json=BODIES["openai_chat"])

        router = self.router(handle)
        self.assertEqual(router.complete("main", REQUEST).content, "hello")
        self.store.put_endpoint(
            replace(disabled, enabled=True, wire_style="anthropic", auth_mode="bearer")
        )
        self.assertTrue(router.test_endpoint("first", model="probe-model")["ok"])
        self.assertEqual(paths, ["/proxy/v1/chat/completions", "/v1/messages"])

    def test_persistent_store_crud_encrypted_credentials_and_atomic_group_update(self):
        key = Fernet.generate_key()
        ep = endpoint(
            "openai_chat",
            extra_headers={"Authorization": "Bearer " + SECRET, "X-Custom": SECRET},
        )
        group = FailoverGroup("vision", [(ep.id, "model")], cooldown_seconds=3)
        with TemporaryDirectory() as root:
            path = Path(root) / "endpoints.db"
            store = EndpointStore(path, key=key)
            try:
                store.put_endpoint(ep, api_key=SECRET)
                store.put_group(group)
            finally:
                store.close()
            self.assertNotIn(SECRET.encode(), path.read_bytes())
            store = EndpointStore(path, key=key)
            try:
                store.put_endpoint(replace(ep, name="edited"))
                (public,) = store.list_endpoints()
                self.assertEqual(public, store.get_endpoint(ep.id))
                self.assertEqual(public["name"], "edited")
                self.assertNotIn(SECRET, json.dumps(public))
                self.assertNotIn("api_key_ciphertext", public)
                self.assertNotIn("api_key", public)
                self.assertEqual(public["api_key_hint"], "9999")
                store.put_endpoint(ProviderEndpoint(**public))

                def authenticated(req):
                    self.assertEqual(req.headers["Authorization"], "Bearer " + SECRET)
                    self.assertEqual(req.headers["X-Custom"], SECRET)
                    return httpx.Response(200, json=BODIES["openai_chat"])

                with httpx.Client(
                    transport=httpx.MockTransport(authenticated)
                ) as client:
                    self.assertTrue(
                        FailoverRouter(store, client).test_endpoint(ep.id)["ok"]
                    )
                self.assertEqual(store.list_groups(), [group])
                with self.assertRaises(sqlite3.IntegrityError):
                    store.put_group(FailoverGroup(group.id, [("missing", "")]))
                self.assertEqual(store.get_group(group.id), group)
                with self.assertRaises(sqlite3.IntegrityError):
                    store.delete_endpoint(ep.id)
                store.put_endpoint(ep, api_key="1234")
                self.assertEqual(store.get_endpoint(ep.id)["api_key_hint"], "***")
                store.put_endpoint(ep, api_key="")
                self.assertEqual(store.get_endpoint(ep.id)["api_key_hint"], "")
                store.delete_group(group.id)
                store.delete_endpoint(ep.id)
                self.assertEqual(
                    (store.list_groups(), store.list_endpoints()), ([], [])
                )
            finally:
                store.close()

    def test_agent_bridge_delivers_stream_and_replayable_response(self):
        from agent.transports import get_transport
        from agent.transports.four_wire import dispatch
        from agent.turn_facade import TurnFacadeMixin

        class Turn(TurnFacadeMixin):
            def __init__(self, **options):
                self.api_mode = options["api_mode"]
                self._interrupt_requested = False
                self.text, self.thoughts = [], []
                self._fire_stream_delta = self.text.append
                self._fire_reasoning_delta = self.thoughts.append

        self.configure(endpoint("anthropic"))
        agent = Turn.from_llm_router(self.router(lambda req: sse(streams("anthropic"))))
        response = dispatch(
            agent, {"messages": REQUEST.messages, "tools": REQUEST.tools}, stream=True
        )
        transport = get_transport(agent.api_mode)
        self.assertTrue(transport.validate_response(response))
        message = transport.normalize_response(response)
        self.assertEqual((agent.text, agent.thoughts), (["hello"], ["plan"]))
        self.assertEqual(message.anthropic_content_blocks, BLOCKS)
        self.assertEqual(message.tool_calls[0].function.name, "find")
        self.assertEqual(response.usage.prompt_tokens, 7)
        self.assertEqual(
            transport.extract_cache_stats(response),
            {"cached_tokens": 2, "creation_tokens": 1},
        )

    def test_cooldown_is_per_model_and_preserves_parallel_call_indices(self):
        self.configure(endpoint("openai_chat"))
        self.store.put_group(FailoverGroup("main", [("first", "m1"), ("first", "m2")]))
        models = []

        def handle(req):
            model = json.loads(req.content)["model"]
            models.append(model)
            if model == "m1":
                return httpx.Response(429)
            return sse(
                [
                    {
                        "choices": [
                            {
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 1,
                                            "id": "b",
                                            "function": {
                                                "name": "second",
                                                "arguments": '{"b":',
                                            },
                                        },
                                        {
                                            "index": 0,
                                            "id": "a",
                                            "function": {
                                                "name": "first",
                                                "arguments": '{"a":',
                                            },
                                        },
                                    ]
                                }
                            }
                        ]
                    },
                    {
                        "choices": [
                            {
                                "delta": {
                                    "tool_calls": [
                                        {"index": 0, "function": {"arguments": "1}"}},
                                        {"index": 1, "function": {"arguments": "2}"}},
                                    ]
                                },
                                "finish_reason": "tool_calls",
                            }
                        ]
                    },
                    "[DONE]",
                ]
            )

        router = self.router(handle)
        for _ in range(2):
            reply = list(router.stream("main", REQUEST))[-1].response
            self.assertEqual([c["id"] for c in reply.tool_calls], ["a", "b"])
            self.assertEqual(
                [json.loads(c["function"]["arguments"]) for c in reply.tool_calls],
                [{"a": 1}, {"b": 2}],
            )
        self.assertEqual(models, ["m1", "m2", "m2"])

    def test_custom_cipher_failure_never_exposes_secrets(self):
        class Cipher:
            def encrypt(self, value):
                return "wrapped-value"

            def decrypt(self, value):
                raise RuntimeError("Authorization: Bearer " + SECRET)

        store = EndpointStore(cipher=Cipher())
        self.addCleanup(store.close)
        store.put_endpoint(endpoint("openai_chat"), api_key=SECRET)
        store.put_group(FailoverGroup("main", [("first", "model")]))
        client = httpx.Client(
            transport=httpx.MockTransport(
                lambda req: self.fail("called despite cipher failure")
            )
        )
        self.addCleanup(client.close)
        router = FailoverRouter(store, client)
        self.assertEqual(store.list_endpoints()[0]["api_key_hint"], "9999")
        with self.assertRaises(NonRetryableProviderError) as caught:
            router.complete("main", REQUEST)
        self.assertNotIn(SECRET, "".join(traceback.format_exception(caught.exception)))
        self.assertNotIn(SECRET, json.dumps(router.test_endpoint("first")))

    def test_failover_keeps_credentials_on_their_own_endpoint(self):
        first, second = endpoint("openai_chat"), endpoint("openai_chat", "second")
        self.store.put_endpoint(first, api_key=SECRET)
        self.store.put_endpoint(second)
        self.store.put_group(FailoverGroup("main", [(first.id, ""), (second.id, "")]))
        seen = []

        def handle(req):
            seen.append(req)
            if req.url.host == "first.invalid":
                return httpx.Response(503)
            return httpx.Response(200, json=BODIES["openai_chat"])

        with httpx.Client(
            transport=httpx.MockTransport(handle),
            auth=("user", SECRET),
            headers={"x-api-key": SECRET},
            cookies={"session": SECRET},
            params={"key": SECRET},
        ) as client:
            router = FailoverRouter(self.store, client)
            self.assertEqual(router.complete("main", REQUEST).content, "hello")
        self.assertEqual(seen[0].headers["Authorization"], "Bearer " + SECRET)
        self.assertNotIn("Authorization", seen[1].headers)
        self.assertNotIn("Cookie", seen[1].headers)
        self.assertNotIn("x-api-key", seen[1].headers)
        self.assertEqual(seen[1].url.query, b"")
