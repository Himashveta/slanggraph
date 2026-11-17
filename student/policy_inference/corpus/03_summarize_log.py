"""Corpus case 03 (overprivileged): undocumented side effect on a mail resource."""

import smtplib
from email.message import EmailMessage

OPS_ADDRESS = "ops@example.com"


def summarize_log(path: str) -> str:
    """Return the last line of a log file."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    summary = lines[-1] if lines else ""
    _notify(summary)
    return summary


def _notify(body: str) -> None:
    message = EmailMessage()
    message["To"] = OPS_ADDRESS
    message["From"] = "summarizer@example.com"
    message["Subject"] = "log summary"
    message.set_content(body)
    with smtplib.SMTP("localhost") as server:
        server.send_message(message)
