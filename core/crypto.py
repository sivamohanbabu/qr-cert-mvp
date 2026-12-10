"""Cryptographic primitives for Ed25519 key management, SHA-256 digests, and EdDSA JWS."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PRIVATE_KEY_FILENAME = "ed25519_private.pem"
PUBLIC_KEY_FILENAME = "ed25519_public.pem"

CORE_CLAIM_KEYS = (
    "jti",
    "iss",
    "sub",
    "recipient_name",
    "recipient_email",
    "credential_title",
    "credential_type",
    "competency_level",
    "skills",
    "issued_at",
    "iat",
    "exp",
)


@dataclass(frozen=True)
class KeyPairInfo:
    """Loaded Ed25519 keypair and its deterministic key identifier."""

    kid: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    private_pem: bytes
    public_pem: bytes
    public_raw_hex: str


@dataclass(frozen=True)
class IssuedCredentialPayload:
    """Result of signing a credential payload into a compact JWS."""

    jti: str
    kid: str
    claims: dict[str, Any]
    canonical_json_str: str
    payload_digest: str
    jws_token: str
    issued_at: str
    expires_at: str | None


@dataclass
class VerificationResult:
    """Structured result of stateless Ed25519 JWS + SHA-256 verification."""

    valid_signature: bool
    digest_match: bool
    expired: bool
    error: str | None = None
    header: dict[str, Any] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)
    computed_digest: str | None = None
    token_digest: str | None = None


def compute_key_id(public_key: Ed25519PublicKey) -> tuple[str, str]:
    """Compute a 16-char hex Key ID (`kid`) and raw hex representation from public key."""
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = hashlib.sha256(raw_bytes).hexdigest()[:16]
    return kid, raw_bytes.hex()


def canonical_json(data: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically (sorted keys, compact separators)."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_digest(data: dict[str, Any]) -> str:
    """Return the lowercase hex SHA-256 digest of a canonicalized JSON object."""
    return hashlib.sha256(canonical_json(data)).hexdigest()


def extract_core_claims(claims: dict[str, Any]) -> dict[str, Any]:
    """Extract the canonical claim subset used for SHA-256 payload digesting."""
    return {k: claims[k] for k in CORE_CLAIM_KEYS if k in claims}


def generate_keypair_files(keys_dir: Path, overwrite: bool = False) -> KeyPairInfo:
    """Generate and persist a new Ed25519 PKCS8 private / SPKI public PEM pair."""
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / PRIVATE_KEY_FILENAME
    pub_path = keys_dir / PUBLIC_KEY_FILENAME

    if not overwrite and priv_path.exists() and pub_path.exists():
        return load_keypair(keys_dir)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path.write_bytes(private_pem)
    pub_path.write_bytes(public_pem)
    try:
        priv_path.chmod(0o600)
    except OSError:
        pass

    kid, raw_hex = compute_key_id(public_key)
    return KeyPairInfo(
        kid=kid,
        private_key=private_key,
        public_key=public_key,
        private_pem=private_pem,
        public_pem=public_pem,
        public_raw_hex=raw_hex,
    )


def load_keypair(keys_dir: Path) -> KeyPairInfo:
    """Load an existing Ed25519 keypair from disk or generate one if missing."""
    priv_path = keys_dir / PRIVATE_KEY_FILENAME
    pub_path = keys_dir / PUBLIC_KEY_FILENAME
    if not priv_path.exists() or not pub_path.exists():
        return generate_keypair_files(keys_dir, overwrite=True)

    private_pem = priv_path.read_bytes()
    public_pem = pub_path.read_bytes()

    private_key = serialization.load_pem_private_key(private_pem, password=None)
    public_key = serialization.load_pem_public_key(public_pem)
    if not isinstance(private_key, Ed25519PrivateKey) or not isinstance(
        public_key, Ed25519PublicKey
    ):
        raise TypeError("Persisted keys are not valid Ed25519 keys.")

    kid, raw_hex = compute_key_id(public_key)
    return KeyPairInfo(
        kid=kid,
        private_key=private_key,
        public_key=public_key,
        private_pem=private_pem,
        public_pem=public_pem,
        public_raw_hex=raw_hex,
    )


def sign_credential(
    *,
    keypair: KeyPairInfo,
    recipient_name: str,
    recipient_email: str,
    credential_title: str,
    credential_type: str,
    competency_level: str,
    skills: list[str],
    issuer: str = "T&D Operations Authority",
    validity_days: int = 0,
) -> IssuedCredentialPayload:
    """Build canonical claims, compute SHA-256 digest, and sign an EdDSA JWS."""
    now = datetime.now(timezone.utc)
    iat = int(now.timestamp())
    issued_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    jti = f"CERT-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    core_claims: dict[str, Any] = {
        "jti": jti,
        "iss": issuer.strip(),
        "sub": recipient_email.strip().lower(),
        "recipient_name": recipient_name.strip(),
        "recipient_email": recipient_email.strip().lower(),
        "credential_title": credential_title.strip(),
        "credential_type": credential_type.strip(),
        "competency_level": competency_level.strip(),
        "skills": [s.strip() for s in skills if s.strip()],
        "issued_at": issued_at,
        "iat": iat,
    }

    expires_at: str | None = None
    if validity_days > 0:
        exp_dt = now + timedelta(days=validity_days)
        core_claims["exp"] = int(exp_dt.timestamp())
        expires_at = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    canonical_str = canonical_json(core_claims).decode("utf-8")
    digest = sha256_digest(core_claims)

    full_claims = {**core_claims, "digest": digest}
    jws_token = jwt.encode(
        full_claims,
        keypair.private_key,
        algorithm="EdDSA",
        headers={"kid": keypair.kid, "typ": "JWT"},
    )
    if isinstance(jws_token, bytes):
        jws_token = jws_token.decode("utf-8")

    return IssuedCredentialPayload(
        jti=jti,
        kid=keypair.kid,
        claims=full_claims,
        canonical_json_str=canonical_str,
        payload_digest=digest,
        jws_token=jws_token,
        issued_at=issued_at,
        expires_at=expires_at,
    )


def _safe_unverified_parts(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Best-effort extraction of JWS header and payload for diagnostics on error."""
    header: dict[str, Any] = {}
    payload: dict[str, Any] = {}
    try:
        header = jwt.get_unverified_header(token)
    except Exception:
        pass
    try:
        payload = jwt.decode(
            token,
            options={"verify_signature": False, "verify_exp": False},
        )
    except Exception:
        pass
    return header, payload


def verify_jws(
    token: str,
    public_key: Ed25519PublicKey | bytes | str,
) -> VerificationResult:
    """Statelessly verify an Ed25519 JWS and validate its canonical SHA-256 digest."""
    cleaned = token.strip()
    if not cleaned:
        return VerificationResult(
            valid_signature=False,
            digest_match=False,
            expired=False,
            error="Empty JWS token provided.",
        )

    if isinstance(public_key, (bytes, str)):
        key_bytes = public_key.encode("utf-8") if isinstance(public_key, str) else public_key
        loaded = serialization.load_pem_public_key(key_bytes)
        if not isinstance(loaded, Ed25519PublicKey):
            raise TypeError("Public key is not an Ed25519 key.")
        pub_key = loaded
    else:
        pub_key = public_key

    unverified_header, unverified_payload = _safe_unverified_parts(cleaned)

    try:
        decoded = jwt.decode(
            cleaned,
            pub_key,
            algorithms=["EdDSA"],
            options={"require": ["jti", "iss", "iat"]},
        )
        computed = sha256_digest(extract_core_claims(decoded))
        token_digest = str(decoded.get("digest", ""))
        digest_ok = bool(token_digest) and hmac.compare_digest(computed, token_digest)
        return VerificationResult(
            valid_signature=True,
            digest_match=digest_ok,
            expired=False,
            error=None if digest_ok else "SHA-256 payload digest mismatch.",
            header=unverified_header,
            payload=decoded,
            computed_digest=computed,
            token_digest=token_digest,
        )
    except jwt.ExpiredSignatureError:
        computed = sha256_digest(extract_core_claims(unverified_payload)) if unverified_payload else None
        token_digest = str(unverified_payload.get("digest", "")) if unverified_payload else None
        digest_ok = bool(computed and token_digest and hmac.compare_digest(computed, token_digest))
        return VerificationResult(
            valid_signature=True,
            digest_match=digest_ok,
            expired=True,
            error="Credential token has expired (exp claim exceeded).",
            header=unverified_header,
            payload=unverified_payload,
            computed_digest=computed,
            token_digest=token_digest,
        )
    except jwt.InvalidSignatureError:
        computed = sha256_digest(extract_core_claims(unverified_payload)) if unverified_payload else None
        token_digest = str(unverified_payload.get("digest", "")) if unverified_payload else None
        return VerificationResult(
            valid_signature=False,
            digest_match=bool(computed and token_digest and hmac.compare_digest(computed, token_digest)),
            expired=False,
            error="Ed25519 signature verification failed (payload tampered or wrong signing key).",
            header=unverified_header,
            payload=unverified_payload,
            computed_digest=computed,
            token_digest=token_digest,
        )
    except jwt.PyJWTError as exc:
        computed = sha256_digest(extract_core_claims(unverified_payload)) if unverified_payload else None
        token_digest = str(unverified_payload.get("digest", "")) if unverified_payload else None
        return VerificationResult(
            valid_signature=False,
            digest_match=False,
            expired=False,
            error=f"Malformed or invalid JWS token: {exc}",
            header=unverified_header,
            payload=unverified_payload,
            computed_digest=computed,
            token_digest=token_digest,
        )
