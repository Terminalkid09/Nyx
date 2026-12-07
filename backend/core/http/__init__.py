"""Shared HTTP execution layer for every active Nyx module.

Repeater, Intruder, Scanner and the browser bridge must all send requests the
same way, or a payload that works in one tool silently fails in another. This
package owns that contract: one request spec, one result shape, one place that
decides between ``httpx`` and the optional ``curl_cffi`` impersonation backend.
"""

from core.http.executor import (
    CURL_CFFI_AVAILABLE,
    ExecutionResult,
    ExecutorConfigError,
    HttpExecutor,
    RequestSpec,
    ResponseData,
)

__all__ = [
    "CURL_CFFI_AVAILABLE",
    "ExecutionResult",
    "ExecutorConfigError",
    "HttpExecutor",
    "RequestSpec",
    "ResponseData",
]
