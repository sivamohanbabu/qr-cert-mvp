"""Level-Q QR generation, OpenCV QR decoding, and monochrome vector PDF certificates."""

from __future__ import annotations

import io
import json
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import cv2
import numpy as np
import qrcode
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.utils import ImageReader, simpleSplit
from reportlab.pdfgen import canvas


MONO_BLACK = colors.HexColor("#0A0A0A")
MONO_CHARCOAL = colors.HexColor("#2B2B2B")
MONO_SLATE = colors.HexColor("#5C5C5C")
MONO_RULE = colors.HexColor("#C8C8C8")
MONO_PANEL = colors.HexColor("#F5F5F5")
MONO_WHITE = colors.HexColor("#FFFFFF")


def build_verification_url(base_url: str, token: str) -> str:
    """Build a verification URL embedding the compact JWS token in `?t=<jws>`."""
    cleaned = base_url.strip().rstrip("/") or "http://localhost:8501"
    return f"{cleaned}/?{urlencode({'t': token})}"


def extract_token_from_input(raw_text: str) -> str:
    """Extract a compact JWS from either a verification URL (`?t=...`) or raw token."""
    text = raw_text.strip()
    if not text:
        return ""
    if "://" in text or text.startswith("/?") or "t=" in text:
        parsed = urlparse(text)
        query_params = parse_qs(parsed.query)
        if "t" in query_params and query_params["t"]:
            return query_params["t"][0].strip()
    return text


def _render_qr_png_bytes(
    data: str,
    box_size: int,
    border: int,
    mask_pattern: int | None = None,
) -> bytes:
    """Render a Level-Q monochrome PNG QR code for an optional ISO mask pattern."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_Q,
        box_size=box_size,
        border=border,
        mask_pattern=mask_pattern,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#000000", back_color="#FFFFFF").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def generate_qr_png(data: str, box_size: int = 8, border: int = 4) -> bytes:
    """Generate a high-contrast monochrome PNG QR code with Level-Q (25%) ECC.

    Verifies that the chosen ISO QR mask pattern decodes cleanly with OpenCV so
    uploaded PNG badges work deterministically in the verification tab.
    """
    png_bytes = _render_qr_png_bytes(data, box_size=box_size, border=border)
    if decode_qr_from_image_bytes(png_bytes) == [data]:
        return png_bytes

    for mask in (2, 3, 5, 0, 4, 6, 1, 7):
        candidate = _render_qr_png_bytes(
            data, box_size=box_size, border=border, mask_pattern=mask
        )
        if decode_qr_from_image_bytes(candidate) == [data]:
            return candidate

    return png_bytes


def _try_decode_matrix(detector: cv2.QRCodeDetector, mat: np.ndarray) -> list[str]:
    """Run multi- and single-QR OpenCV detection on one image matrix."""
    found: list[str] = []
    ok, decoded_info, _, _ = detector.detectAndDecodeMulti(mat)
    if ok and decoded_info:
        for item in decoded_info:
            if item and item not in found:
                found.append(item)
    if found:
        return found

    single, _, _ = detector.detectAndDecode(mat)
    if single:
        found.append(single)
    return found


def decode_qr_from_image_bytes(image_bytes: bytes) -> list[str]:
    """Decode one or more QR payloads from PNG/JPG bytes using OpenCV + NumPy."""
    if not image_bytes:
        return []

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return []

    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    padded = cv2.copyMakeBorder(
        gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255
    )

    candidates: list[np.ndarray] = [
        img,
        gray,
        otsu,
        padded,
        cv2.rotate(padded, cv2.ROTATE_90_CLOCKWISE),
        cv2.rotate(padded, cv2.ROTATE_180),
        cv2.rotate(padded, cv2.ROTATE_90_COUNTERCLOCKWISE),
        cv2.resize(padded, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA),
        cv2.resize(padded, None, fx=1.5, fy=1.5, interpolation=cv2.INTER_NEAREST),
    ]

    for candidate in candidates:
        decoded_values = _try_decode_matrix(detector, candidate)
        if decoded_values:
            return decoded_values

    return []


def _parse_skills(credential: dict[str, Any]) -> list[str]:
    skills = credential.get("skills", [])
    if isinstance(skills, str):
        try:
            parsed = json.loads(skills)
            if isinstance(parsed, list):
                return [str(s) for s in parsed if str(s).strip()]
        except json.JSONDecodeError:
            return [s.strip() for s in skills.split(",") if s.strip()]
    if isinstance(skills, list):
        return [str(s) for s in skills if str(s).strip()]
    return []


def _draw_corner_ticks(c: canvas.Canvas, x: float, y: float, w: float, h: float) -> None:
    tick = 10
    c.setStrokeColor(MONO_BLACK)
    c.setLineWidth(1.4)
    # Bottom-left
    c.line(x, y + tick, x, y)
    c.line(x, y, x + tick, y)
    # Bottom-right
    c.line(x + w - tick, y, x + w, y)
    c.line(x + w, y, x + w, y + tick)
    # Top-left
    c.line(x, y + h - tick, x, y + h)
    c.line(x, y + h, x + tick, y + h)
    # Top-right
    c.line(x + w - tick, y + h, x + w, y + h)
    c.line(x + w, y + h, x + w, y + h - tick)


def generate_certificate_pdf(credential: dict[str, Any], qr_png_bytes: bytes) -> bytes:
    """Render a minimalist monochrome landscape A4 vector PDF certificate with QR."""
    buf = io.BytesIO()
    page_w, page_h = landscape(A4)
    c = canvas.Canvas(buf, pagesize=(page_w, page_h))

    jti = str(credential.get("jti", "CERT-UNKNOWN"))
    recipient_name = str(credential.get("recipient_name", "Recipient"))
    recipient_email = str(credential.get("recipient_email", ""))
    title = str(credential.get("credential_title", "Verified Credential"))
    cred_type = str(credential.get("credential_type", "Certificate"))
    level = str(credential.get("competency_level", "Practitioner"))
    issuer = str(credential.get("issuer", "T&D Operations Authority"))
    kid = str(credential.get("kid", ""))
    digest = str(credential.get("payload_digest") or credential.get("digest") or "")
    issued_at = str(credential.get("issued_at", ""))[:10]
    expires_at = credential.get("expires_at")
    expiry_label = str(expires_at)[:10] if expires_at else "NON-EXPIRING"
    skills = _parse_skills(credential)

    c.setTitle(f"{jti} - {recipient_name}")
    c.setAuthor(issuer)
    c.setSubject(f"{title} ({cred_type})")

    # Background & minimalist monochrome double frame
    c.setFillColor(MONO_WHITE)
    c.rect(0, 0, page_w, page_h, stroke=0, fill=1)

    margin = 26
    c.setStrokeColor(MONO_BLACK)
    c.setLineWidth(1.5)
    c.rect(margin, margin, page_w - 2 * margin, page_h - 2 * margin, stroke=1, fill=0)

    inner_margin = 33
    c.setStrokeColor(MONO_RULE)
    c.setLineWidth(0.6)
    c.rect(
        inner_margin,
        inner_margin,
        page_w - 2 * inner_margin,
        page_h - 2 * inner_margin,
        stroke=1,
        fill=0,
    )
    _draw_corner_ticks(
        c,
        inner_margin - 2,
        inner_margin - 2,
        page_w - 2 * (inner_margin - 2),
        page_h - 2 * (inner_margin - 2),
    )

    content_x = 58
    content_right = page_w - 58
    content_w = content_right - content_x

    # Top Header Bar
    top_y = page_h - 68
    c.setFillColor(MONO_BLACK)
    c.setFont("Helvetica-Bold", 10)
    c.drawString(content_x, top_y, issuer.upper())

    c.setFillColor(MONO_SLATE)
    c.setFont("Courier", 8.5)
    c.drawRightString(content_right, top_y, f"CREDENTIAL ID: {jti}")

    c.setStrokeColor(MONO_BLACK)
    c.setLineWidth(0.8)
    c.line(content_x, top_y - 12, content_right, top_y - 12)

    # Credential Type Pill
    pill_y = top_y - 44
    badge_label = (
        "VERIFIED SKILL BADGE"
        if cred_type.lower() == "skill badge"
        else "CERTIFICATE OF COMPLETION"
    )
    c.setFillColor(MONO_BLACK)
    pill_w = max(165, c.stringWidth(badge_label, "Helvetica-Bold", 8.5) + 24)
    c.rect(content_x, pill_y, pill_w, 20, stroke=0, fill=1)
    c.setFillColor(MONO_WHITE)
    c.setFont("Helvetica-Bold", 8.5)
    c.drawString(content_x + 12, pill_y + 6.5, badge_label)

    # Competency Level tag next to pill
    level_label = f"LEVEL: {level.upper()}"
    c.setStrokeColor(MONO_BLACK)
    c.setLineWidth(0.8)
    level_w = max(110, c.stringWidth(level_label, "Helvetica-Bold", 8.5) + 20)
    c.rect(content_x + pill_w + 10, pill_y, level_w, 20, stroke=1, fill=0)
    c.setFillColor(MONO_BLACK)
    c.drawString(content_x + pill_w + 20, pill_y + 6.5, level_label)

    # Recipient Section
    c.setFillColor(MONO_SLATE)
    c.setFont("Helvetica", 10)
    c.drawString(content_x, pill_y - 32, "THIS DOCUMENT CERTIFIES THAT")

    name_font_size = 30
    while (
        c.stringWidth(recipient_name, "Helvetica-Bold", name_font_size) > content_w
        and name_font_size > 18
    ):
        name_font_size -= 2

    name_y = pill_y - 68
    c.setFillColor(MONO_BLACK)
    c.setFont("Helvetica-Bold", name_font_size)
    c.drawString(content_x, name_y, recipient_name)

    if recipient_email:
        c.setFillColor(MONO_SLATE)
        c.setFont("Courier", 9)
        c.drawString(content_x, name_y - 18, recipient_email)

    # Narrative & Credential Title
    narrative_y = name_y - 46
    c.setFillColor(MONO_SLATE)
    c.setFont("Helvetica", 10.5)
    c.drawString(
        content_x,
        narrative_y,
        "has satisfied all assessment criteria and demonstrated verified proficiency in",
    )

    title_font_size = 20
    title_lines = simpleSplit(title, "Helvetica-Bold", title_font_size, content_w - 190)
    if len(title_lines) > 2:
        title_font_size = 16
        title_lines = simpleSplit(title, "Helvetica-Bold", title_font_size, content_w - 190)

    c.setFillColor(MONO_CHARCOAL)
    c.setFont("Helvetica-Bold", title_font_size)
    title_y = narrative_y - 30
    for idx, line in enumerate(title_lines[:2]):
        c.drawString(content_x, title_y - idx * (title_font_size + 5), line)

    # Skills row
    skills_y = title_y - (len(title_lines[:2]) * (title_font_size + 5)) - 14
    if skills:
        c.setFillColor(MONO_SLATE)
        c.setFont("Helvetica-Bold", 8)
        c.drawString(content_x, skills_y, "VERIFIED COMPETENCIES:")

        tag_x = content_x
        tag_y = skills_y - 22
        c.setFont("Helvetica", 8)
        for skill in skills[:6]:
            tag_w = c.stringWidth(skill, "Helvetica", 8) + 14
            if tag_x + tag_w > content_right - 195:
                break
            c.setFillColor(MONO_PANEL)
            c.setStrokeColor(MONO_RULE)
            c.setLineWidth(0.6)
            c.rect(tag_x, tag_y, tag_w, 16, stroke=1, fill=1)
            c.setFillColor(MONO_CHARCOAL)
            c.drawString(tag_x + 7, tag_y + 5, skill)
            tag_x += tag_w + 6

    # Bottom Cryptographic Verification Zone
    footer_top = 188
    c.setStrokeColor(MONO_RULE)
    c.setLineWidth(0.75)
    c.line(content_x, footer_top, content_right, footer_top)

    # QR Box on bottom-right
    qr_box_size = 124
    qr_card_w = 148
    qr_card_h = 142
    qr_card_x = content_right - qr_card_w
    qr_card_y = 44

    c.setFillColor(MONO_PANEL)
    c.setStrokeColor(MONO_BLACK)
    c.setLineWidth(0.9)
    c.rect(qr_card_x, qr_card_y, qr_card_w, qr_card_h, stroke=1, fill=1)

    qr_reader = ImageReader(io.BytesIO(qr_png_bytes))
    c.drawImage(
        qr_reader,
        qr_card_x + (qr_card_w - qr_box_size) / 2,
        qr_card_y + 15,
        width=qr_box_size,
        height=qr_box_size,
        preserveAspectRatio=True,
        mask="auto",
    )
    c.setFillColor(MONO_BLACK)
    c.setFont("Helvetica-Bold", 6.8)
    c.drawCentredString(
        qr_card_x + qr_card_w / 2,
        qr_card_y + 5.5,
        "SCAN TO VERIFY · LEVEL-Q QR",
    )

    # Cryptographic metadata & signature attestation on bottom-left
    meta_x = content_x
    meta_w = qr_card_x - meta_x - 24

    c.setFillColor(MONO_BLACK)
    c.setFont("Helvetica-Bold", 8.5)
    c.drawString(meta_x, footer_top - 20, "CRYPTOGRAPHIC INTEGRITY & PROVENANCE")

    c.setFillColor(MONO_CHARCOAL)
    c.setFont("Courier", 8)
    c.drawString(meta_x, footer_top - 38, f"SIGNATURE ALG : Ed25519 (EdDSA / RFC 8032)")
    c.drawString(meta_x, footer_top - 52, f"SIGNING KEY ID: {kid}")
    c.drawString(
        meta_x,
        footer_top - 66,
        f"ISSUED DATE   : {issued_at}    VALIDITY: {expiry_label}",
    )

    digest_line_1 = digest[:32]
    digest_line_2 = digest[32:]
    c.drawString(meta_x, footer_top - 82, f"SHA-256 DIGEST: {digest_line_1}")
    if digest_line_2:
        c.drawString(meta_x, footer_top - 94, f"                {digest_line_2}")

    # Authority signature rule
    sig_y = 54
    c.setStrokeColor(MONO_BLACK)
    c.setLineWidth(0.7)
    c.line(meta_x, sig_y + 14, meta_x + min(230, meta_w), sig_y + 14)
    c.setFillColor(MONO_SLATE)
    c.setFont("Helvetica", 7.8)
    c.drawString(
        meta_x,
        sig_y + 3,
        f"Digitally signed by {issuer} · Stateless JWS embedded in QR",
    )

    c.showPage()
    c.save()
    return buf.getvalue()
