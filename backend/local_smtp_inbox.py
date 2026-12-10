"""
Lightweight local SMTP server + Web Inbox viewer for testing NetShield AI email alerts offline.
Listens for SMTP on localhost:1025 and serves a web inbox UI at http://localhost:8025.

Usage:
  cd backend
  .\\.venv\\Scripts\\python.exe local_smtp_inbox.py

Then set in backend/.env:
  SMTP_HOST=localhost
  SMTP_PORT=1025
  SMTP_USE_TLS=false
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
import html
import json

RECEIVED_EMAILS: list[dict] = []


async def handle_smtp_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    writer.write(b"220 netshield-local-smtp ESMTP ready\r\n")
    await writer.drain()

    mail_from = ""
    rcpt_to: list[str] = []
    in_data = False
    data_lines: list[bytes] = []

    try:
        while True:
            raw_line = await reader.readline()
            if not raw_line:
                break

            if in_data:
                if raw_line in (b".\r\n", b".\n"):
                    raw_msg = b"".join(data_lines)
                    parsed = BytesParser(policy=policy.default).parsebytes(raw_msg)
                    body_part = parsed.get_body(preferencelist=("plain", "html"))
                    body_text = body_part.get_content() if body_part else raw_msg.decode("utf-8", errors="replace")
                    RECEIVED_EMAILS.insert(
                        0,
                        {
                            "id": len(RECEIVED_EMAILS) + 1,
                            "from": str(parsed.get("From") or mail_from),
                            "to": str(parsed.get("To") or ", ".join(rcpt_to)),
                            "subject": str(parsed.get("Subject") or "(No Subject)"),
                            "body": str(body_text).strip(),
                            "received_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                        },
                    )
                    del RECEIVED_EMAILS[100:]
                    in_data = False
                    data_lines.clear()
                    writer.write(b"250 2.0.0 Message accepted for local inbox\r\n")
                    await writer.drain()
                else:
                    if raw_line.startswith(b".."):
                        raw_line = raw_line[1:]
                    data_lines.append(raw_line)
                continue

            line = raw_line.decode("utf-8", errors="replace").strip()
            upper = line.upper()

            if upper.startswith("EHLO"):
                writer.write(b"250-netshield-local-smtp\r\n250-SIZE 10485760\r\n250 8BITMIME\r\n")
            elif upper.startswith("HELO"):
                writer.write(b"250 netshield-local-smtp\r\n")
            elif upper.startswith("MAIL FROM:"):
                mail_from = line.split(":", 1)[1].strip().strip("<>")
                writer.write(b"250 2.1.0 OK\r\n")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(line.split(":", 1)[1].strip().strip("<>"))
                writer.write(b"250 2.1.5 OK\r\n")
            elif upper == "DATA":
                in_data = True
                data_lines.clear()
                writer.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif upper == "RSET":
                mail_from = ""
                rcpt_to.clear()
                writer.write(b"250 2.0.0 Reset OK\r\n")
            elif upper == "NOOP":
                writer.write(b"250 2.0.0 OK\r\n")
            elif upper == "QUIT":
                writer.write(b"221 2.0.0 Bye\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"500 Command not recognized\r\n")

            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


def _render_inbox_html() -> str:
    rows = ""
    for msg in RECEIVED_EMAILS:
        rows += (
            "<div class='card'>"
            f"<div class='meta'><span><strong>To:</strong> {html.escape(msg['to'])}</span>"
            f"<span>{html.escape(msg['received_at'])}</span></div>"
            f"<h3>{html.escape(msg['subject'])}</h3>"
            f"<div class='from'>From: {html.escape(msg['from'])}</div>"
            f"<pre>{html.escape(msg['body'])}</pre>"
            "</div>"
        )
    if not rows:
        rows = "<p class='empty'>No emails received yet. Trigger an alert notification in NetShield AI.</p>"

    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta http-equiv='refresh' content='5'>"
        "<title>NetShield AI Local SMTP Inbox</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#f8fafc;color:#0f172a;margin:2rem auto;max-width:860px;padding:0 1rem}"
        "header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #e2e8f0;padding-bottom:.75rem;margin-bottom:1.25rem}"
        ".card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:1rem;margin-bottom:1rem}"
        ".meta{display:flex;justify-content:space-between;font-size:12px;color:#64748b;margin-bottom:.35rem}"
        "h3{margin:.2rem 0 .35rem;font-size:15px}.from{font-size:12px;color:#475569;margin-bottom:.6rem}"
        "pre{background:#f1f5f9;padding:.75rem;border-radius:6px;font-size:12px;white-space:pre-wrap;margin:0}"
        ".empty{color:#64748b;font-size:14px;background:#fff;border:1px solid #e2e8f0;padding:2rem;border-radius:10px;text-align:center}"
        "</style></head><body>"
        f"<header><div><strong>NetShield AI Local SMTP Inbox</strong> ({len(RECEIVED_EMAILS)} messages)</div>"
        "<span style='font-size:12px;color:#64748b'>SMTP: localhost:1025 · Auto-refreshes every 5s</span></header>"
        f"{rows}</body></html>"
    )


async def handle_http_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        request_line = await reader.readline()
        while True:
            hdr = await reader.readline()
            if not hdr or hdr in (b"\r\n", b"\n"):
                break

        path = request_line.decode("utf-8", errors="replace").split(" ")[1] if b" " in request_line else "/"
        if path == "/api/messages":
            body = json.dumps(RECEIVED_EMAILS).encode("utf-8")
            ctype = "application/json; charset=utf-8"
        else:
            body = _render_inbox_html().encode("utf-8")
            ctype = "text/html; charset=utf-8"

        headers = (
            f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(headers + body)
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def main():
    smtp_server = await asyncio.start_server(handle_smtp_client, "127.0.0.1", 1025)
    http_server = await asyncio.start_server(handle_http_client, "127.0.0.1", 8025)
    print("[INFO] Local SMTP server listening on 127.0.0.1:1025")
    print("[INFO] Web Inbox UI running at http://localhost:8025")
    async with smtp_server, http_server:
        await asyncio.gather(smtp_server.serve_forever(), http_server.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
