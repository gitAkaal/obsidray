"""Take known secret shapes out of input text, so they never reach an output.

This knows common key formats and names such as `password` with a value, not every possible secret.
"""

import re

# Control characters, and the marks that make text read in another order than it is stored.
HIDDEN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# A closing quote after a name, which has backslashes in JSON that is itself inside a string.
CLOSE = r"""\\*["']?[ \t]*"""
# A name that is given a value, so the value is hidden whatever it looks like.
ASSIGNED = (
    r"(?:(?:password|passwd|pwd|passphrase|(?:account|access|api|secret|private)[_-]?key"
    rf"|secret|token)(?:{CLOSE}:?=+>?"
    # {"name": "DB_PASSWORD", "value": "..."}
    r"""|\\*["']\s*,\s*\\*["']value\\*["']\s*:)|[?&]sig=)[ \t]*"""
)
# These also occur in plain sentences, so a value without quotes must have a digit.
# After ":" or "/" a password is part of a resource name such as an ARN, and "secret: db-1" is how
# a resource is named, so "secret" and "token" need quotes here.
MENTIONED = (
    rf"(?:(?<![:/])(?:password|passwd|pwd|passphrase){CLOSE}:"
    rf"|(?:account|access|api|secret|private)[_-]?key{CLOSE}:"
    r"""|(?:secret|token)\\*["'][ \t]*:"""
    r"|(?<!\S)(?:--?(?:password|passwd|pwd)[ \t]|/(?:password|pwd):)"
    r"|\bbearer[ \t]|\bauthorization:[ \t]*basic[ \t])[ \t]*"
)
PLAIN_VALUE = r"""(?!(?:true|false|null|none)(?:[\s,;)}\]"'\\]|\Z))"""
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
    # The user and password in a connection address, but not a port with an "@" in its path.
    r"""|(?<=://)[^\s/:@]*:(?!\d{1,5}[/?#])(?:[^\s"'<>]{1,200}|[^\s/@]+)(?=@)"""
    rf"""|(?P<quoted>(?:{ASSIGNED}|{MENTIONED})(?P<quote>\\*["']))(?=\S){PLAIN_VALUE}"""
    r"(?:(?!(?P=quote))(?:\\+.|[^\\\n]))+"
    rf"""|(?P<assigned>{ASSIGNED}){PLAIN_VALUE}[^\s"';]+"""
    rf"""|(?P<mentioned>{MENTIONED})(?=[^\s"';]{{0,200}}\d)[^\s"';]{{6,}}""",
    re.IGNORECASE | re.DOTALL,
)


def safe_text(text: str) -> str:
    """`text` without secrets, hidden characters or lone surrogates that no file can hold."""
    text = HIDDEN.sub("", text.encode(errors="replace").decode())
    return SECRETS.sub(_hide, text)


def _hide(found: re.Match[str]) -> str:
    return (found["quoted"] or found["assigned"] or found["mentioned"] or "") + "[redacted]"
