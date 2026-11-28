"""Tool-wrapper provider detection.

This distribution only ships the Huawei Cloud provider, which always runs
through the standard check/service engine, so no provider is a tool wrapper.
"""


def is_tool_wrapper_provider(provider: str) -> bool:
    """Always False: Huawei Cloud runs through the standard check engine."""
    return False
