"""Model-facing transcription of a local workspace audio file."""

from agent.file_safety import get_nt_namespace_error
from tools.file_tools_paths import _resolve_path_for_task, _terminal_env_type_for_task
from tools.registry import registry, tool_result
from tools.transcription_tools import transcribe_audio


def asr_transcribe(args: dict, *, task_id: str | None = None) -> str:
    file_path = args.get("file_path")
    task_id = task_id or "default"
    try:
        if not isinstance(file_path, str) or not file_path or get_nt_namespace_error(file_path):
            raise ValueError("A local audio file path is required.")
        if _terminal_env_type_for_task(task_id) != "local":
            raise ValueError("Transcription requires a local audio file.")
        path = _resolve_path_for_task(file_path, task_id)
        result = transcribe_audio(str(path), source="asr_transcribe")
        result.setdefault("provider", "none")
    except (ValueError, OSError) as exc:
        result = {"success": False, "transcript": "", "provider": "none", "error": str(exc)}
    return tool_result(result)


registry.register(
    name="asr_transcribe", toolset="asr", handler=asr_transcribe,
    schema={"name": "asr_transcribe", "description": "Transcribe speech from an audio file in the workspace.",
            "parameters": {"type": "object", "properties": {"file_path": {"type": "string"}},
                           "required": ["file_path"], "additionalProperties": False}},
)
