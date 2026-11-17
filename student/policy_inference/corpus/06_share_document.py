"""Corpus case 06 (conditional): shared rules plus a rule for one mode only."""

import smtplib
from email.message import EmailMessage


def share_document(mode: str, path: str, recipient: str = "") -> str:
    """Return a document's text; in email mode, also mail it to `recipient`."""
    if mode not in {"view", "email"}:
        raise ValueError(f"unsupported mode: {mode!r}")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if mode == "email":
        message = EmailMessage()
        message["To"] = recipient
        message["From"] = "sharer@example.com"
        message["Subject"] = "shared document"
        message.set_content(text)
        with smtplib.SMTP("localhost") as server:
            server.send_message(message)
    return text
