"""OpenAI-compatible audio endpoints selected by server-side tts/stt.provider = http.

Configure <section>.providers.http with base_url, model, timeout_sec, max_bytes,
and optionally api_key or api_key_env (looked up in the active secret scope).
"""

import json
import math
from pathlib import Path
from typing import Any

import httpx

from agent.secret_scope import get_secret
from agent.transcription_provider import TranscriptionProvider
from agent.tts_provider import TTSProvider, resolve_output_format
from tools.transcription_common import MAX_FILE_SIZE, _error_result, _ok_result
from tools.tts_command_provider import _get_named_provider_config
from utils.files import atomic_write_bytes


class _AudioServiceError(ValueError):
    """An error that is safe to return to the caller."""


class _HttpAudioProvider:
    name = "http"

    def __init__(self, base_url: str, model: str, *, api_key: str | None = None,
                 timeout_sec: float = 60, max_bytes: int = MAX_FILE_SIZE,
                 transport: httpx.BaseTransport | None = None):
        try:
            url = httpx.URL(base_url)
        except (TypeError, httpx.InvalidURL):
            raise ValueError("Invalid audio base_url.") from None
        if url.scheme not in {"http", "https"} or not url.host or url.userinfo or url.query or url.fragment:
            raise ValueError("Audio base_url must be an HTTP(S) API base URL.")
        if not isinstance(model, str) or not model.strip():
            raise ValueError("Audio model is required.")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
            raise ValueError("Audio max_bytes must be a positive integer.")
        if (not isinstance(timeout_sec, (int, float)) or isinstance(timeout_sec, bool)
                or not math.isfinite(timeout_sec) or timeout_sec <= 0):
            raise ValueError("Audio timeout_sec must be positive and finite.")
        self.base_url = str(url).rstrip("/")
        if not self.base_url.endswith("/v1"):
            self.base_url += "/v1"
        self.model = model
        self.max_bytes = max_bytes
        self.timeout_sec = timeout_sec
        if api_key and not (isinstance(api_key, str) and api_key.isascii() and api_key.isprintable()):
            raise ValueError("Invalid audio API key.")
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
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
                   timeout_sec=settings.get("timeout_sec", 60), max_bytes=settings.get("max_bytes", MAX_FILE_SIZE))

    def _post(self, endpoint: str, limit: int, **kwargs) -> bytes:
        # Some endpoints reflect the Authorization header in their error body.
        try:
            with httpx.Client(transport=self._transport, timeout=self.timeout_sec) as client:
                with client.stream("POST", f"{self.base_url}/audio/{endpoint}", headers=self._headers,
                                   **kwargs) as response:
                    if not response.is_success:
                        raise _AudioServiceError(f"Audio service returned HTTP {response.status_code}.")
                    media_type = response.headers.get("content-type", "").partition(";")[0].lower()
                    if endpoint == "speech" and media_type and not (
                        media_type.startswith("audio/") or media_type == "application/octet-stream"
                    ):
                        raise _AudioServiceError("Audio service returned a non-audio response.")
                    body = bytearray()
                    for chunk in response.iter_bytes(chunk_size=64 * 1024):
                        if len(body) + len(chunk) > limit:
                            raise _AudioServiceError("Audio service response exceeds the size limit.")
                        body.extend(chunk)
                    if not body:
                        raise _AudioServiceError("Audio service returned an empty response.")
                    return bytes(body)
        except _AudioServiceError:
            raise
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError):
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
        atomic_write_bytes(output_path, audio, mode=0o600)
        return str(output_path)


class HttpOpenAICompatibleASRProvider(_HttpAudioProvider, TranscriptionProvider):
    def transcribe(self, file_path: str, *, model: str | None = None, language: str | None = None,
                   **extra: Any) -> dict[str, Any]:
        try:
            path = Path(file_path)
            if not path.is_file():
                return _error_result("Audio file not found.", provider=self.name)
            with path.open("rb") as f:
                audio = f.read(self.max_bytes + 1)
            if len(audio) > self.max_bytes:
                return _error_result("Audio file exceeds the size limit.", provider=self.name)
            fields = {"model": model or self.model}
            if language:
                fields["language"] = language
            if extra.get("prompt"):
                fields["prompt"] = extra["prompt"]
            response = self._post("transcriptions", MAX_FILE_SIZE, data=fields, files={"file": (path.name, audio)})
            transcript = json.loads(response)["text"]
            if not isinstance(transcript, str):
                raise TypeError
            return _ok_result(transcript, self.name)
        except _AudioServiceError as exc:
            return _error_result(str(exc), provider=self.name)
        except (OSError, KeyError, TypeError, ValueError):
            return _error_result("Could not read the audio file or transcription response.", provider=self.name)
