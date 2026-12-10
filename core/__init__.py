"""Core modules for Ed25519 JWS certification, Level-Q QR/PDF generation, and SQLite ledger."""

from .crypto import (
    IssuedCredentialPayload,
    KeyPairInfo,
    VerificationResult,
    canonical_json,
    extract_core_claims,
    generate_keypair_files,
    load_keypair,
    sha256_digest,
    sign_credential,
    verify_jws,
)
from .ledger import CredentialLedger
from .mailer import (
    EmailDispatchResult,
    SMTPConfig,
    build_certificate_email,
    is_valid_email,
    send_certificate_email,
)
from .qr_pdf import (
    build_verification_url,
    decode_qr_from_image_bytes,
    extract_token_from_input,
    generate_certificate_pdf,
    generate_qr_png,
)

__all__ = [
    "CredentialLedger",
    "EmailDispatchResult",
    "IssuedCredentialPayload",
    "KeyPairInfo",
    "SMTPConfig",
    "VerificationResult",
    "build_certificate_email",
    "build_verification_url",
    "canonical_json",
    "decode_qr_from_image_bytes",
    "extract_core_claims",
    "extract_token_from_input",
    "generate_certificate_pdf",
    "generate_keypair_files",
    "generate_qr_png",
    "is_valid_email",
    "load_keypair",
    "send_certificate_email",
    "sha256_digest",
    "sign_credential",
    "verify_jws",
]
