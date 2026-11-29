"""Bridge a core failover group to the agent's request and response contracts."""

from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace

from agent.transports import register_transport
from agent.transports.types import NormalizedResponse, Usage, build_tool_call
from core.llm import NormalizedRequest


class FourWireTransport:
    def normalize_response(self, response):
        return response.message

    def validate_response(self, response):
        return isinstance(getattr(response, "message", None), NormalizedResponse)

    def extract_cache_stats(self, response):
        return {
            "cached_tokens": response.message.usage.cached_tokens,
            "creation_tokens": response.usage.cache_creation_input_tokens,
        }


register_transport("four_wire", FourWireTransport)


def create_routed_agent(agent_cls, router, group, **options):
    targets = router.store.get_group(group).ordered_targets
    if not targets:
        raise ValueError("Cannot construct an agent for an empty group")
    for endpoint_id, model in targets:
        endpoint = router.store.get_endpoint(endpoint_id)
        if endpoint["enabled"]:
            break
    else:
        raise ValueError(
            "Cannot construct an agent for a group without an enabled target"
        )
    model = model or endpoint["default_model"]
    options.setdefault("base_url", endpoint["base_url"])
    agent = agent_cls(
        model=model, provider=endpoint["wire_style"], api_mode="four_wire", **options
    )
    agent.llm_router = router
    agent.llm_group = group
    return agent


def dispatch(agent, kwargs, *, stream=False, on_first_delta=None):
    request = NormalizedRequest(
        kwargs["messages"],
        kwargs.get("tools") or [],
        kwargs.get("max_tokens"),
        kwargs.get("temperature"),
        kwargs.get("thinking"),
    )

    def for_target(wire_style, base_url, model):
        if wire_style != "anthropic":
            return request
        from agent.agent_runtime_helpers import plan_cache_sections_for_destination

        messages, tools = plan_cache_sections_for_destination(
            request.messages,
            request.tools,
            provider=wire_style,
            api_mode="anthropic_messages",
            base_url=base_url,
            model=model,
            cache_disabled=getattr(agent, "_cache_disabled", False),
            cache_ttl=getattr(agent, "_cache_ttl", None),
            cache_ttl_auto=getattr(agent, "_cache_ttl_auto", False),
            static_system_prefix=getattr(agent, "_cached_system_prompt_static", None),
            session_system_prompt=getattr(agent, "_cached_system_prompt", None),
        )
        tool_marks = {
            i: m["cache_control"]
            for i, m in enumerate(messages)
            if m["role"] == "tool" and "cache_control" in m
        }
        return replace(
            request, messages=messages, tools=tools, tool_cache_breakpoints=tool_marks
        )

    if not stream:
        result = agent.llm_router.complete(agent.llm_group, for_target)
    else:
        with closing(agent.llm_router.stream(agent.llm_group, for_target)) as events:
            for event in events:
                if agent._interrupt_requested:
                    raise InterruptedError("Agent interrupted during model call")
                if on_first_delta:
                    on_first_delta()
                    on_first_delta = None
                if event.type == "done":
                    result = event.response
                    break
                if event.type == "text":
                    agent._fire_stream_delta(event.text)
                elif event.type == "reasoning":
                    agent._fire_reasoning_delta(event.text)
            else:
                raise RuntimeError("Model stream ended without a response")
    usage = result.usage
    calls = [
        build_tool_call(c["id"], c["function"]["name"], c["function"]["arguments"])
        for c in result.tool_calls
    ]
    msg = NormalizedResponse(
        result.content,
        calls or None,
        result.finish_reason,
        result.reasoning,
        Usage(
            usage.input_tokens,
            usage.output_tokens,
            usage.total_tokens,
            usage.cached_tokens,
        ),
        result.replay,
    )
    # Existing usage accounting reads the SDK-style detail buckets on the outer response.
    return SimpleNamespace(
        model=result.model,
        message=msg,
        usage=SimpleNamespace(
            prompt_tokens=usage.input_tokens,
            completion_tokens=usage.output_tokens,
            total_tokens=usage.total_tokens,
            cache_creation_input_tokens=usage.cache_write_tokens,
            prompt_tokens_details={"cached_tokens": usage.cached_tokens},
            completion_tokens_details={"reasoning_tokens": usage.reasoning_tokens},
        ),
    )
