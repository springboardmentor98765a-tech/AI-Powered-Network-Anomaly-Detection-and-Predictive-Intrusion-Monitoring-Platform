import os, smtplib
from email.message import EmailMessage

def send_email(to_address: str, subject: str, body: str) -> bool:
    host = os.getenv("SMTP_HOST")
    if not host or not to_address:
        return False
    msg = EmailMessage(); msg["Subject"] = subject
    msg["From"] = os.getenv("SMTP_FROM", os.getenv("SMTP_USER", "netshield@localhost"))
    msg["To"] = to_address; msg.set_content(body)
    port = int(os.getenv("SMTP_PORT", "587"))
    with smtplib.SMTP(host, port, timeout=8) as server:
        if os.getenv("SMTP_STARTTLS", "true").lower() == "true": server.starttls()
        if os.getenv("SMTP_USER"): server.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PASSWORD", ""))
        server.send_message(msg)
    return True
