"""Send one-time codes by email (SMTP) and to the phone by Telegram (free) or SMS (Twilio).
Secrets come from environment variables only.

DEV ONLY: with OTP_CONSOLE_MODE=true the codes are printed in the server log instead of being sent.
Without either a provider or console mode, sending fails closed (nobody can log in with codes).
"""
from __future__ import annotations

import base64
import logging
import smtplib
import ssl
import sys
import urllib.parse
import urllib.request
from email.message import EmailMessage

from app.core.errors import ServiceUnavailable

log = logging.getLogger("otp")


class Notifier:
    def __init__(self, settings):
        self.s = settings

    @property
    def email_ready(self) -> bool:
        return bool(self.s.smtp_host and self.s.smtp_from)

    @property
    def sms_ready(self) -> bool:
        return bool(self.s.twilio_account_sid and self.s.twilio_auth_token and self.s.twilio_from)

    @property
    def telegram_ready(self) -> bool:
        return bool(self.s.telegram_bot_token)

    def can_send(self) -> bool:
        return self.s.otp_console_mode or (self.email_ready and (self.sms_ready or self.telegram_ready))

    def send_code(self, email: str, phone: str, email_code: str, phone_code: str, ttl_s: int,
                  telegram_chat_id: str | None = None) -> None:
        mins = max(1, ttl_s // 60)
        life = f"{ttl_s} seconds" if ttl_s < 120 else f"{mins} minutes"
        use_tg = bool(self.telegram_ready and telegram_chat_id)
        if self.s.otp_console_mode:
            log.warning("OTP (console mode, DEV ONLY) email=%s code=%s | phone=%s code=%s", email, email_code, phone,
                        phone_code)
            return
        if not (self.email_ready and (use_tg or self.sms_ready)):
            raise ServiceUnavailable("Login codes cannot be sent: email/SMS delivery is not configured",
                                     "OTP_NOT_CONFIGURED")
        try:
            self._email(email, "Your Gov-Doc sign-in code",
                        f"Your sign-in code is {email_code}. It works for {life}. "
                        "If this was not you, do not share it and tell your administrator.")
            msg = f"Gov-Doc sign-in code: {phone_code}. Valid {life}. Never share it."
            if use_tg:
                self._telegram(telegram_chat_id or "", msg)
            else:
                self._sms(phone, msg)
        except ServiceUnavailable:
            raise
        except Exception as e:  # network/provider errors: never leak details to the caller
            log.error("OTP delivery failed: %s", type(e).__name__)
            raise ServiceUnavailable("Could not send the login codes. Try again shortly.", "OTP_SEND_FAILED") from e

    def send_phone_code(self, phone: str, code: str, ttl_s: int, telegram_chat_id: str | None = None,
                        purpose: str = "consent") -> None:
        """One code to a holder's phone (consent to show their details to an officer)."""
        life = f"{ttl_s // 60} minutes" if ttl_s >= 120 else f"{ttl_s} seconds"
        if purpose == "consent":
            msg = (f"Gov-Doc: an officer asks to see your full document details. Code: {code}. Valid {life}. "
                   "Only read it out if you are happy to show them. Never share it otherwise.")
        else:
            msg = f"Gov-Doc {purpose} code: {code}. Valid {life}. Never share it with anyone."
        if self.s.otp_console_mode:
            log.warning("CONSENT CODE (console mode, DEV ONLY) phone=%s code=%s", phone, code)
            return
        try:
            if self.telegram_ready and telegram_chat_id:
                self._telegram(telegram_chat_id, msg)
            elif self.sms_ready:
                self._sms(phone, msg)
            else:
                raise ServiceUnavailable("SMS delivery is not configured", "OTP_NOT_CONFIGURED")
        except ServiceUnavailable:
            raise
        except Exception as e:
            log.error("consent code delivery failed: %s", type(e).__name__)
            raise ServiceUnavailable("Could not send the code to the holder. Try again shortly.",
                                     "OTP_SEND_FAILED") from e

    def send_secret_key(self, phone: str, key: str, telegram_chat_id: str | None = None) -> None:
        """Text a new holder their secret key (activation code), like an OTP. Raises ServiceUnavailable on failure."""
        msg = (f"Gov-Doc: your secret key is {key}. Use it to activate your account and every time you log in. "
               "Keep it private. Staff will never ask you for it.")
        if self.s.otp_console_mode:
            # The key lasts for life, so it goes to the terminal only and is never written to the log files.
            print(f"SECRET KEY (console mode, DEV ONLY) phone={phone} key={key}", file=sys.stderr, flush=True)
            return
        try:
            if self.telegram_ready and telegram_chat_id:
                self._telegram(telegram_chat_id, msg)
            elif self.sms_ready:
                self._sms(phone, msg)
            else:
                raise ServiceUnavailable("SMS delivery is not configured", "OTP_NOT_CONFIGURED")
        except ServiceUnavailable:
            raise
        except Exception as e:
            log.error("secret key delivery failed: %s", type(e).__name__)
            raise ServiceUnavailable("Could not text the secret key.", "OTP_SEND_FAILED") from e

    def _email(self, to: str, subject: str, body: str) -> None:
        m = EmailMessage()
        m["From"], m["To"], m["Subject"] = self.s.smtp_from, to, subject
        m.set_content(body)
        ctx = ssl.create_default_context()
        if self.s.smtp_port == 465:
            srv = smtplib.SMTP_SSL(self.s.smtp_host, self.s.smtp_port, timeout=15, context=ctx)
        else:
            srv = smtplib.SMTP(self.s.smtp_host, self.s.smtp_port, timeout=15)
        with srv:
            if self.s.smtp_port != 465 and self.s.smtp_starttls:
                srv.starttls(context=ctx)
            if self.s.smtp_user:
                srv.login(self.s.smtp_user, self.s.smtp_password or "")
            srv.send_message(m)

    def _sms(self, to: str, body: str) -> None:
        sid = self.s.twilio_account_sid
        url = f"https://api.twilio.com/2010-04-01/Accounts/{urllib.parse.quote(sid or '')}/Messages.json"
        data = urllib.parse.urlencode({"To": to, "From": self.s.twilio_from, "Body": body}).encode()
        auth = base64.b64encode(f"{sid}:{self.s.twilio_auth_token}".encode()).decode()
        req = urllib.request.Request(url, data=data, method="POST", headers={"Authorization": "Basic " + auth})
        with urllib.request.urlopen(req, timeout=15) as r:  # nosec B310
            if r.status >= 300:
                raise RuntimeError(f"sms provider status {r.status}")

    def _telegram(self, chat_id: str, text: str) -> None:
        url = f"https://api.telegram.org/bot{self.s.telegram_bot_token}/sendMessage"
        data = urllib.parse.urlencode({"chat_id": chat_id, "text": text}).encode()
        req = urllib.request.Request(url, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:  # nosec B310
            if r.status >= 300:
                raise RuntimeError(f"telegram status {r.status}")
