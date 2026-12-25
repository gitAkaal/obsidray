"""Take known secret shapes out of input text, so they never reach an output.

This knows common key formats and `password=value` pairs, not every possible secret.
"""

import re

SECRETS = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_\w{50,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{35}"
    r"|\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    # Not after ":" or "/", where these words are part of a resource name such as an ARN.
    # "secret" and "token" need "=" or a quoted key: "secret: db-1" is how a resource is named.
    r"""|(?P<name>(?<![a-z:/])(?:(?:password|passwd|secret_access_key|api[_-]?key)["']?\s*[=:]"""
    r"""|(?:secret|token)(?:\s*=|["']\s*:))\s*["']?)(?=[^\s"',;]*\d)[^\s"',;]{8,}""",
    re.IGNORECASE | re.DOTALL,
)


def safe_text(text: str) -> str:
    """`text` without secrets, and without lone surrogates that no file can hold."""
    text = text.encode(errors="replace").decode()
    return SECRETS.sub(lambda found: (found["name"] or "") + "[redacted]", text)
