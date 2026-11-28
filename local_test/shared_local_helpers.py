from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

def _module_of(cls):
    """The package that holds the SDK model classes (the SDK keeps one class per submodule)."""
    parent = sys.modules[cls.__module__.rsplit(".", 1)[0]]
    return parent if hasattr(parent, cls.__name__) else sys.modules[cls.__module__]


def _convert(value: Any, type_str: str, module) -> Any:
    if value is None:
        return None
    if type_str.startswith("list["):
        return [_convert(v, type_str[5:-1], module) for v in value]
    cls = getattr(module, type_str, None)
    if cls is not None and hasattr(cls, "openapi_types"):
        return build_model(cls, value)
    return value


def build_model(cls, data: Dict[str, Any]):
    """Build an SDK model from a dict and fail on any field the SDK does not have."""
    unknown = set(data) - set(cls.openapi_types)
    if unknown:
        raise ValueError(
            f"Field(s) {sorted(unknown)} do not exist on SDK model {cls.__name__}. "
            "The local data must use the same field names as the Huawei Cloud API. "
            f"The SDK model has: {sorted(cls.openapi_types)}"
        )
    module = _module_of(cls)
    return cls(**{k: _convert(v, cls.openapi_types[k], module) for k, v in data.items()})


def build_items(response_cls, field: str, items: List[Dict[str, Any]]) -> list:
    """Build the items of a response list field, with the item class taken from the SDK."""
    type_str = response_cls.openapi_types[field]  # for example "list[TrackerResponseBody]"
    return _convert(items, type_str, _module_of(response_cls))


def load_local_data(path: Optional[Path] = None) -> Dict[str, Any]:
    return json.loads(Path(path or DEFAULT_DATA_FILE).read_text(encoding="utf-8"))


class LocalApiError(Exception):
    """What the SDK raises for an API error (carries status_code and error_code)."""

    def __init__(self, message: str, status_code: int = 400, error_code: str = "CTS.0001"):
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class _Injection:
    """Failure injection shared by the local clients (same idea as LocalIAMClient)."""

    def __init__(self, fail: Optional[Dict[str, Exception]], throttle_once: Optional[set]):
        self.fail = dict(fail or {})
        self.throttle_once = set(throttle_once or ())
        self.calls: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def enter(self, method: str, *scopes: str, **extra) -> None:
        """Record the call; raise the injected error for the most specific matching key."""
        with self._lock:
            self.calls.append({"method": method, **extra})
            throttled = method in self.throttle_once
            self.throttle_once.discard(method)
        if throttled:
            raise LocalApiError("Throttling", status_code=429, error_code="Throttling")
        for scope in scopes:
            key = f"{method}:{scope}"
            if key in self.fail:
                raise self.fail[key]
        if method in self.fail:
            raise self.fail[method]


