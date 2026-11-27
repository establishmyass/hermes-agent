"""Native model wires. types defines the contract, store owns credentials, router dispatches."""

from .router import (
    FailoverRouter,
    NonRetryableProviderError,
    RetryableProviderError,
    register_wire_adapter,
)
from .store import EndpointStore, FernetCipher, SecretCipher
from .types import (
    FailoverGroup,
    NormalizedRequest,
    NormalizedResponse,
    ProviderEndpoint,
    StreamEvent,
    UsageMetrics,
    WireAdapter,
    WireStyle,
)

__all__ = [
    "EndpointStore",
    "FailoverGroup",
    "FailoverRouter",
    "FernetCipher",
    "NonRetryableProviderError",
    "NormalizedRequest",
    "NormalizedResponse",
    "ProviderEndpoint",
    "RetryableProviderError",
    "SecretCipher",
    "StreamEvent",
    "UsageMetrics",
    "WireAdapter",
    "WireStyle",
    "register_wire_adapter",
]
