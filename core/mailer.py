"""Python SMTP delivery module for sending signed PDF certificates and QR badges."""

from __future__ import annotations

import html
import os
import re
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass(frozen=True)
class SMTPConfig:
    """SMTP connection settings for dispatching issued credentials."""

    host: str
    port: int = 587
    username: str = ""
    password: str = ""
    sender_email: str = ""
    security_mode: str = "STARTTLS"  # "STARTTLS" | "SSL" | "NONE"
    timeout_seconds: int = 15

    @classmethod
    def from_env(cls) -> SMTPConfig:
        """Load default SMTP configuration from environment variables."""
        port_raw = os.getenv("SMTP_PORT", "587").strip()
        try:
            port = int(port_raw)
        except ValueError:
            port = 587

        security = os.getenv("SMTP_SECURITY", "").strip().upper()
        if security not in {"STARTTLS", "SSL", "NONE"}:
            use_ssl = os.getenv("SMTP_USE_SSL", "").strip().lower() in {"1", "true", "yes"}
            use_tls = os.getenv("SMTP_USE_TLS", "true").strip().lower() in {"1", "true", "yes"}
            if use_ssl or port == 465:
                security = "SSL"
            elif use_tls:
                security = "STARTTLS"
            else:
                security = "NONE"

        username = os.getenv("SMTP_USERNAME", "").strip()
        sender = os.getenv("SMTP_FROM", "").strip() or username
        return cls(
            host=os.getenv("SMTP_HOST", "").strip(),
            port=port,
            username=username,
            password=os.getenv("SMTP_PASSWORD", ""),
            sender_email=sender,
            security_mode=security,
        )

    def is_configured(self) -> bool:
        """Return True when the minimum required SMTP fields are present."""
        return bool(self.host.strip() and (self.sender_email.strip() or self.username.strip()))


@dataclass(frozen=True)
class EmailDispatchResult:
    """Structured outcome of an SMTP certificate dispatch attempt."""

    sent: bool
    recipient: str
    subject: str
    message: str
    error: str | None = None


def is_valid_email(address: str) -> bool:
    """Perform basic syntax validation on an email address."""
    return bool(_EMAIL_RE.match(address.strip()))


def build_certificate_email(
    *,
    sender_email: str,
    recipient_email: str,
    credential: dict[str, Any],
    verify_url: str,
    pdf_bytes: bytes,
    qr_png_bytes: bytes | None = None,
) -> EmailMessage:
    """Construct a multipart plain/HTML EmailMessage with PDF and optional QR attachments."""
    jti = str(credential.get("jti", "CERT-UNKNOWN"))
    recipient_name = str(credential.get("recipient_name", "Recipient"))
    title = str(credential.get("credential_title", "Verified Credential"))
    cred_type = str(credential.get("credential_type", "Certificate"))
    level = str(credential.get("competency_level", "Practitioner"))
    issuer = str(credential.get("iss") or credential.get("issuer") or "T&D Operations Authority")
    kid = str(credential.get("kid", ""))
    digest = str(credential.get("payload_digest") or credential.get("digest") or "")
    issued_at = str(credential.get("issued_at", ""))
    expires_at = credential.get("expires_at") or "Non-expiring"

    msg = EmailMessage()
    msg["Subject"] = f"[{issuer}] Your Verified {cred_type}: {title} ({jti})"
    msg["From"] = sender_email
    msg["To"] = recipient_email

    plain_body = (
        f"Hello {recipient_name},\n\n"
        f"Congratulations! Your tamper-evident {cred_type} has been issued and signed with Ed25519.\n\n"
        f"Credential Details\n"
        f"------------------\n"
        f"Credential ID  : {jti}\n"
        f"Title          : {title}\n"
        f"Competency     : {level}\n"
        f"Issued By      : {issuer}\n"
        f"Issued At      : {issued_at}\n"
        f"Expires At     : {expires_at}\n"
        f"Signing Key ID : {kid}\n"
        f"SHA-256 Digest : {digest}\n\n"
        f"Instant Verification Link:\n{verify_url}\n\n"
        f"Attached you will find your monochrome vector PDF certificate"
        + (" and Level-Q verification QR badge.\n" if qr_png_bytes else ".\n")
    )
    msg.set_content(plain_body)

    esc = html.escape
    html_body = f"""\
<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #18181b; line-height: 1.5; max-width: 640px; margin: 0 auto; padding: 20px;">
  <div style="border: 1px solid #d4d4d8; border-radius: 8px; padding: 24px; background: #ffffff;">
    <p style="font-size: 11px; letter-spacing: 1px; text-transform: uppercase; color: #52525b; margin: 0 0 6px 0;">{esc(issuer)}</p>
    <h2 style="margin: 0 0 12px 0; color: #09090b;">Your Verified {esc(cred_type)} is Ready</h2>
    <p style="margin: 0 0 16px 0;">Hello <strong>{esc(recipient_name)}</strong>,</p>
    <p style="margin: 0 0 16px 0;">
      Your digital credential <strong>{esc(title)}</strong> ({esc(level)}) has been cryptographically signed
      using <strong>Ed25519 (EdDSA)</strong> and registered in the T&amp;D verification ledger.
    </p>
    <table style="width: 100%; border-collapse: collapse; font-size: 13px; margin-bottom: 18px; background: #fafafa; border: 1px solid #e4e4e7;">
      <tr><td style="padding: 8px 10px; border-bottom: 1px solid #e4e4e7; color: #52525b;">Credential ID</td><td style="padding: 8px 10px; border-bottom: 1px solid #e4e4e7; font-family: monospace;">{esc(jti)}</td></tr>
      <tr><td style="padding: 8px 10px; border-bottom: 1px solid #e4e4e7; color: #52525b;">Issued / Expiry</td><td style="padding: 8px 10px; border-bottom: 1px solid #e4e4e7;">{esc(issued_at)} &rarr; {esc(str(expires_at))}</td></tr>
      <tr><td style="padding: 8px 10px; border-bottom: 1px solid #e4e4e7; color: #52525b;">Signing Key ID</td><td style="padding: 8px 10px; border-bottom: 1px solid #e4e4e7; font-family: monospace;">{esc(kid)}</td></tr>
      <tr><td style="padding: 8px 10px; color: #52525b;">SHA-256 Digest</td><td style="padding: 8px 10px; font-family: monospace; word-break: break-all;">{esc(digest)}</td></tr>
    </table>
    <p style="margin: 0 0 18px 0;">
      <a href="{esc(verify_url)}" style="display: inline-block; background: #09090b; color: #ffffff; text-decoration: none; padding: 10px 16px; border-radius: 6px; font-weight: 600; font-size: 13px;">Verify Credential Online</a>
    </p>
    <p style="font-size: 12px; color: #52525b; margin: 0;">
      Attached: monochrome vector PDF certificate (<code>{esc(jti)}.pdf</code>){" and Level-Q QR badge PNG" if qr_png_bytes else ""}.
    </p>
  </div>
</body>
</html>
"""
    msg.add_alternative(html_body, subtype="html")

    msg.add_attachment(
        pdf_bytes,
        maintype="application",
        subtype="pdf",
        filename=f"{jti}.pdf",
    )
    if qr_png_bytes:
        msg.add_attachment(
            qr_png_bytes,
            maintype="image",
            subtype="png",
            filename=f"{jti}_qr.png",
        )
    return msg


def send_certificate_email(
    *,
    config: SMTPConfig,
    recipient_email: str,
    credential: dict[str, Any],
    verify_url: str,
    pdf_bytes: bytes,
    qr_png_bytes: bytes | None = None,
) -> EmailDispatchResult:
    """Send an issued certificate PDF (and optional QR PNG) via Python smtplib."""
    recipient = recipient_email.strip()
    sender = (config.sender_email or config.username).strip()
    jti = str(credential.get("jti", "CERT-UNKNOWN"))
    title = str(credential.get("credential_title", "Verified Credential"))
    subject = f"Your Verified Credential: {title} ({jti})"

    if not config.host.strip():
        return EmailDispatchResult(
            sent=False,
            recipient=recipient,
            subject=subject,
            message="SMTP host is not configured.",
            error="Missing SMTP_HOST. Configure SMTP settings in the Email Delivery panel or environment.",
        )
    if not sender or not is_valid_email(sender):
        return EmailDispatchResult(
            sent=False,
            recipient=recipient,
            subject=subject,
            message="Valid sender email address is required.",
            error="Missing or invalid SMTP sender email address.",
        )
    if not is_valid_email(recipient):
        return EmailDispatchResult(
            sent=False,
            recipient=recipient,
            subject=subject,
            message="Invalid recipient email address.",
            error=f"Invalid recipient email: {recipient!r}",
        )

    msg = build_certificate_email(
        sender_email=sender,
        recipient_email=recipient,
        credential=credential,
        verify_url=verify_url,
        pdf_bytes=pdf_bytes,
        qr_png_bytes=qr_png_bytes,
    )

    security_mode = config.security_mode.upper().strip()
    ssl_ctx = ssl.create_default_context()

    try:
        if security_mode == "SSL":
            with smtplib.SMTP_SSL(
                config.host.strip(),
                int(config.port),
                timeout=config.timeout_seconds,
                context=ssl_ctx,
            ) as server:
                if config.username.strip() and config.password:
                    server.login(config.username.strip(), config.password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(
                config.host.strip(),
                int(config.port),
                timeout=config.timeout_seconds,
            ) as server:
                server.ehlo()
                if security_mode == "STARTTLS":
                    server.starttls(context=ssl_ctx)
                    server.ehlo()
                if config.username.strip() and config.password:
                    server.login(config.username.strip(), config.password)
                server.send_message(msg)

        return EmailDispatchResult(
            sent=True,
            recipient=recipient,
            subject=msg["Subject"],
            message=f"Certificate {jti} emailed via {config.host}:{config.port} ({security_mode}) to {recipient}.",
        )
    except Exception as exc:
        return EmailDispatchResult(
            sent=False,
            recipient=recipient,
            subject=msg["Subject"],
            message="SMTP delivery failed.",
            error=str(exc),
        )
