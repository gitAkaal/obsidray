"""Take known secret shapes out of input text, so they never reach an output.

This knows common key formats and `password=value` pairs, not every possible secret.
"""

import re

# Control characters, and the marks that make text read in another order than it is stored.
HIDDEN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
SECRETS = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_\w{50,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{35}"
    r"|\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|\bsk-(?:(?:ant|proj|svcacct|admin)-[\w-]{20,}|[A-Za-z0-9]{20,})"
    r"|(?<![\w-])eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z)"
    # The user and password in a connection address.
    r"|(?<=://)[^\s/:@]*:[^\s/@]+(?=@)"
    # Not after ":" or "/", where these words are part of a resource name such as an ARN.
    r"""|(?P<assigned>(?:(?<![:/])(?:password|passwd|pwd)["']?\s*="""
    r"""|(?:account|access)key["']?\s*=|[?&]sig=)\s*["']?)[^\s"';]{8,}"""
    # These also occur in plain sentences, so the value must have a digit.
    # "secret" and "token" need "=" or a quoted key: "secret: db-1" is how a resource is named.
    r"""|(?P<named>(?:(?<![:/])(?:(?:password|passwd|pwd)["']?\s*:"""
    r"""|(?:secret_?access_?key|api[_-]?key)["']?\s*[=:]|(?:secret|token)(?:\s*=|["']\s*:))"""
    r"""|(?<!\S)(?:--?(?:password|passwd|pwd)\s|/(?:password|pwd):)"""
    r"""|\bbearer\s|\bauthorization:\s*basic\s)\s*["']?)(?=[^\s"';]{0,200}\d)[^\s"';]{8,}""",
    re.IGNORECASE | re.DOTALL,
)


def safe_text(text: str) -> str:
    """`text` without secrets, hidden characters or lone surrogates that no file can hold."""
    text = HIDDEN.sub("", text.encode(errors="replace").decode())
    return SECRETS.sub(
        lambda found: (found["assigned"] or found["named"] or "") + "[redacted]", text
    )
