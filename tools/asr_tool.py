"""Model-facing transcription of a local workspace audio file."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from agent.file_safety import get_nt_namespace_error, get_read_block_error
from tools.file_tools_paths import (
    _resolve_path_for_task, _terminal_env_type_for_task, bind_workspace_root, open_workspace_path_fd, workspace_root,
)
from tools.transcription_common import HARD_MAX_AUDIO_BYTES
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
        if (root := workspace_root.get()) is None:
            result = transcribe_audio(str(path), source="asr_transcribe")
        else:
            if blocked := get_read_block_error(str(path)):
                raise ValueError(blocked)
            # Decoders, hooks and SDKs require filenames. Give them a private, bounded snapshot.
            with os.fdopen(open_workspace_path_fd(root, path), "rb") as audio:
                data = audio.read(HARD_MAX_AUDIO_BYTES + 1)
            if len(data) > HARD_MAX_AUDIO_BYTES:
                raise ValueError("Audio file exceeds the size limit.")
            with TemporaryDirectory(prefix="hermes-asr-") as private, bind_workspace_root(private):
                snapshot = Path(private) / path.name
                snapshot.write_bytes(data)
                result = transcribe_audio(str(snapshot), source="asr_transcribe")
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
