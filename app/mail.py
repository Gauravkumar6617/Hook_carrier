"""Sends account emails over SMTP. Without SMTP_HOST (local development) the email is
written to the log instead, so links can be copied from `docker compose logs api`."""

import asyncio
import logging
import smtplib
from email.message import EmailMessage

from app.config import get_settings

log = logging.getLogger("mail")


def _send(msg: EmailMessage) -> None:
    s = get_settings()
    cls = smtplib.SMTP_SSL if s.smtp_port == 465 else smtplib.SMTP
    with cls(s.smtp_host, s.smtp_port, timeout=15) as smtp:
        if s.smtp_port != 465:
            smtp.starttls()
        if s.smtp_user:
            smtp.login(s.smtp_user, s.smtp_password)
        smtp.send_message(msg)


async def send(to: str, subject: str, body: str) -> None:
    s = get_settings()
    if not s.smtp_host:
        log.warning("SMTP_HOST not set; email not sent.\nTo: %s\nSubject: %s\n\n%s",
                    to, subject, body)
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.mail_from, to, subject
    msg.set_content(body)
    try:
        await asyncio.to_thread(_send, msg)
    except (OSError, smtplib.SMTPException):
        log.exception("Couldn't send email to %s", to)
