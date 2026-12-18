
import socket
import smtplib
import ssl

from app.config import settings


class IPv4SMTP_SSL(smtplib.SMTP_SSL):

    def _get_socket(self, host, port, timeout):
        ipv4 = socket.gethostbyname(host)

        print("Connecting through IPv4:", ipv4)

        raw_socket = socket.create_connection(
            (ipv4, port),
            timeout=timeout
        )

        return self.context.wrap_socket(
            raw_socket,
            server_hostname=host
        )


sender = settings.EMAIL_ADDRESS.strip()
password = settings.EMAIL_APP_PASSWORD.replace(" ", "")

if not sender or not password:
    raise ValueError("Email settings are missing in backend/.env")

try:
    print("Connecting to Gmail through IPv4...")

    context = ssl.create_default_context()

    with IPv4SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=30
    ) as smtp:

        smtp.ehlo()

        print("TLS:", smtp.sock.version())
        print("AUTH available:", "auth" in smtp.esmtp_features)

        print("Testing authentication...")

        smtp.login(sender, password)

        print("\nSUCCESS: Gmail authentication completed!")

except Exception as error:
    print("\nFAILED:", type(error).__name__)
    print("Details:", str(error))
