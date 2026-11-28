"""Common parser sensitive arguments.

This module is kept dependency-free (no huaweicloud-compliance-internal imports) so that
``huaweicloud_compliance.lib.cli.redact`` and any provider argument module can import it
without circular-import risk.
"""

SENSITIVE_ARGUMENTS = frozenset({"--shodan"})
