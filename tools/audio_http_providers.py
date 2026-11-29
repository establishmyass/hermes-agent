"""OpenAI-compatible audio endpoints selected by server-side tts/stt.provider = http.

Configure <section>.providers.http with base_url, model, timeout_sec, max_bytes,
and optionally api_key or api_key_env (looked up in the active secret scope).
"""

import asyncio
import json
import os
import stat
from pathlib import Path
from typing import Any

import httpx

from agent.secret_scope import get_secret
from agent.transcription_provider import TranscriptionProvider
from agent.tts_provider import TTSProvider, resolve_output_format
from tools.audio_container import sniff_container
from tools.file_operations_native import atomic_write, open_read_fd
from tools.file_tools_paths import workspace_root
from tools.transcription_common import (
    HARD_MAX_AUDIO_BYTES, HARD_MAX_TIMEOUT_SEC, _error_result, _ok_result, private_audio_request, redact_audio_credentials,
)
from tools.tts_command_provider import _get_named_provider_config
from utils.files import atomic_write_bytes


class _AudioServiceError(ValueError):
    """An error that is safe to return to the caller."""


class _HttpAudioProvider:
    name = "http"

    def __init__(self, base_url: str, model: str, *, api_key: str | None = None,
                 timeout_sec: float = 60, max_bytes: int = HARD_MAX_AUDIO_BYTES,
                 transport: httpx.AsyncBaseTransport | None = None):
        try:
            url = httpx.URL(base_url)
        except (TypeError, httpx.InvalidURL):
            raise ValueError("Invalid audio base_url.") from None
        if url.scheme not in {"http", "https"} or not url.host or url.userinfo or url.query or url.fragment:
            raise ValueError("Audio base_url must be an HTTP(S) API base URL.")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("Audio model is required.")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 0 < max_bytes <= HARD_MAX_AUDIO_BYTES:
            raise ValueError("Audio max_bytes must be a positive integer of at most 25 MiB.")
        if (not isinstance(timeout_sec, (int, float)) or isinstance(timeout_sec, bool)
                or not 0 < timeout_sec <= HARD_MAX_TIMEOUT_SEC):
            raise ValueError("Audio timeout_sec must be positive and at most 120 seconds.")
        self.base_url = str(url).rstrip("/")
        if not self.base_url.endswith("/v1"):
            self.base_url += "/v1"
        self.model = model
        self.max_bytes = max_bytes
        self.timeout_sec = timeout_sec
        if api_key and not (isinstance(api_key, str) and api_key.isascii() and api_key.isprintable()):
            raise ValueError("Invalid audio API key.")
        self._api_key = api_key
        self._headers = {"Accept-Encoding": "identity"}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"
        self._transport = transport

    @classmethod
    def from_config(cls, config: dict):
        settings = _get_named_provider_config(config, cls.name)
        key_name = settings.get("api_key_env")
        if key_name is not None and not isinstance(key_name, str):
            raise ValueError("Audio api_key_env must name a server secret.")
        key = settings.get("api_key") or (get_secret(key_name) if key_name else None)
        if key_name and not key:
            raise ValueError("Configured audio API key is unavailable.")
        return cls(settings.get("base_url", ""), settings.get("model", ""), api_key=key,
                   timeout_sec=settings.get("timeout_sec", 60), max_bytes=settings.get("max_bytes", HARD_MAX_AUDIO_BYTES))

    def _post(self, endpoint: str, limit: int, **kwargs) -> bytes:
        from model_tools import _run_async
        with private_audio_request():
            return _run_async(self._stream_response(endpoint, limit, kwargs))

    async def _stream_response(self, endpoint: str, limit: int, kwargs: dict) -> bytes:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.timeout_sec
        try:
            async with asyncio.timeout_at(deadline), httpx.AsyncClient(
                transport=self._transport, timeout=self.timeout_sec
            ) as client:
                async with client.stream("POST", f"{self.base_url}/audio/{endpoint}", headers=self._headers,
                                         **kwargs) as response:
                    if not response.is_success:
                        raise _AudioServiceError(f"Audio service returned HTTP {response.status_code}.")
                    media_type = response.headers.get("content-type", "").partition(";")[0].lower()
                    if endpoint == "speech" and media_type and not (
                        media_type.startswith("audio/") or media_type == "application/octet-stream"
                    ):
                        raise _AudioServiceError("Audio service returned a non-audio response.")
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise _AudioServiceError("Encoded audio service responses are unsupported.")
                    body = bytearray()
                    async for chunk in response.aiter_bytes():
                        if loop.time() >= deadline:
                            raise TimeoutError
                        if len(body) + len(chunk) > limit:
                            raise _AudioServiceError("Audio service response exceeds the size limit.")
                        body.extend(chunk)
                    if not body:
                        raise _AudioServiceError("Audio service returned an empty response.")
                    return bytes(body)
        except _AudioServiceError:
            raise
        except (TimeoutError, httpx.TimeoutException):
            raise _AudioServiceError("Audio service deadline exceeded.") from None
        except Exception:
            # A transport, decoder or header parser can include the credential in its exception.
            raise _AudioServiceError("Audio service request failed.") from None

    def default_model(self) -> str:
        return self.model


class HttpOpenAICompatibleTTSProvider(_HttpAudioProvider, TTSProvider):
    def synthesize(self, text: str, output_path: str, *, voice: str | None = None, model: str | None = None,
                   speed: float | None = None, format: str = "mp3", **extra: Any) -> str:
        fmt = resolve_output_format(format)
        if fmt != format:
            output_path = str(Path(output_path).with_suffix("." + fmt))
        payload = {"input": text, "model": model or self.model, "voice": voice or "alloy",
                   "response_format": "opus" if fmt == "ogg" else fmt}
        if speed is not None:
            payload["speed"] = speed
        audio = self._post("speech", self.max_bytes, json=payload)
        if not sniff_container(audio):
            raise _AudioServiceError("Audio service returned invalid audio bytes.")
        if self._api_key and self._api_key.encode("ascii") in audio:
            raise _AudioServiceError("Audio service returned a reflected credential.")
        if workspace_root.get() is not None:
            if atomic_write(output_path, audio, mode=0o600):
                raise _AudioServiceError("Could not write workspace audio file.")
        else:
            atomic_write_bytes(output_path, audio, mode=0o600)
        return str(output_path)


class HttpOpenAICompatibleASRProvider(_HttpAudioProvider, TranscriptionProvider):
    def transcribe(self, file_path: str, *, model: str | None = None, language: str | None = None,
                   **extra: Any) -> dict[str, Any]:
        try:
            path = Path(file_path)
            with open(path, "rb", opener=open_read_fd) as f:
                info = os.fstat(f.fileno())
                if not stat.S_ISREG(info.st_mode):
                    return _error_result("Audio input must be a regular file.", provider=self.name)
                if info.st_size > self.max_bytes:
                    return _error_result("Audio file exceeds the size limit.", provider=self.name)
                audio = f.read(self.max_bytes + 1)
            if len(audio) > self.max_bytes:
                return _error_result("Audio file exceeds the size limit.", provider=self.name)
            if not sniff_container(audio):
                return _error_result("Invalid audio file header.", provider=self.name)
            fields = {"model": model or self.model}
            if language:
                fields["language"] = language
            if extra.get("prompt"):
                fields["prompt"] = extra["prompt"]
            response = self._post("transcriptions", HARD_MAX_AUDIO_BYTES, data=fields, files={"file": (path.name, audio)})
            transcript = json.loads(response)["text"]
            if not isinstance(transcript, str):
                raise TypeError
            return _ok_result(redact_audio_credentials(transcript, self._api_key), self.name)
        except FileNotFoundError:
            return _error_result("Audio file not found.", provider=self.name)
        except _AudioServiceError as exc:
            return _error_result(str(exc), provider=self.name)
        except (OSError, KeyError, TypeError, ValueError):
            return _error_result("Could not read the audio file or transcription response.", provider=self.name)
