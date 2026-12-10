"""Streamlit MVP for cryptographic QR certification (Ed25519 + SHA-256 + PDF + SQLite)."""

from __future__ import annotations

import hashlib
import html
import json
import sys
from pathlib import Path
from typing import Any

import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core import (  # noqa: E402
    CredentialLedger,
    EmailDispatchResult,
    KeyPairInfo,
    SMTPConfig,
    VerificationResult,
    build_verification_url,
    decode_qr_from_image_bytes,
    extract_token_from_input,
    generate_certificate_pdf,
    generate_keypair_files,
    generate_qr_png,
    load_keypair,
    send_certificate_email,
    sign_credential,
    verify_jws,
)

DATA_DIR = BASE_DIR / "data"
KEYS_DIR = DATA_DIR / "keys"
LEDGER_DB_PATH = DATA_DIR / "credentials_ledger.db"
DOCS_DIR = BASE_DIR / "docs"
ARCH_IMG_PATH = DOCS_DIR / "architecture.png"
CASE_STUDY_PDF_PATH = DOCS_DIR / "qr_cert_case_study.pdf"

st.set_page_config(
    page_title="T&D Cryptographic Credential Authority",
    page_icon="🔐",
    layout="wide",
)

st.markdown(
    """
    <style>
    .mono-card {
        border: 1px solid #d4d4d8;
        border-radius: 6px;
        padding: 1rem 1.15rem;
        background-color: #fafafa;
        margin-bottom: 0.75rem;
    }
    .verdict-active {
        border-left: 6px solid #16a34a;
        background-color: #f0fdf4;
        padding: 1rem 1.25rem;
        border-radius: 6px;
        margin-bottom: 1rem;
    }
    .verdict-revoked {
        border-left: 6px solid #dc2626;
        background-color: #fef2f2;
        padding: 1rem 1.25rem;
        border-radius: 6px;
        margin-bottom: 1rem;
    }
    .verdict-invalid {
        border-left: 6px solid #b91c1c;
        background-color: #fef2f2;
        padding: 1rem 1.25rem;
        border-radius: 6px;
        margin-bottom: 1rem;
    }
    .verdict-warn {
        border-left: 6px solid #d97706;
        background-color: #fffbeb;
        padding: 1rem 1.25rem;
        border-radius: 6px;
        margin-bottom: 1rem;
    }
    .mono-label {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.82rem;
        color: #52525b;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def get_runtime_services() -> tuple[KeyPairInfo, CredentialLedger]:
    """Load the active Ed25519 keypair and SQLite credential ledger."""
    keypair = load_keypair(KEYS_DIR)
    ledger = CredentialLedger(LEDGER_DB_PATH)
    return keypair, ledger


def get_smtp_config() -> SMTPConfig:
    """Return active SMTPConfig initialized from environment variables or UI session state."""
    env_cfg = SMTPConfig.from_env()
    return SMTPConfig(
        host=str(st.session_state.get("smtp_host", env_cfg.host)),
        port=int(st.session_state.get("smtp_port", env_cfg.port)),
        username=str(st.session_state.get("smtp_username", env_cfg.username)),
        password=str(st.session_state.get("smtp_password", env_cfg.password)),
        sender_email=str(st.session_state.get("smtp_sender", env_cfg.sender_email)),
        security_mode=str(st.session_state.get("smtp_security", env_cfg.security_mode)),
    )


def dispatch_latest_email_if_enabled(
    *,
    trigger_label: str,
    require_download_toggle: bool = False,
) -> None:
    """Send the latest issued PDF certificate via Python smtplib and save outcome."""
    if require_download_toggle and not st.session_state.get("auto_email_on_download", False):
        return
    latest = st.session_state.get("latest_issued")
    if not latest:
        return

    recipient = str(
        st.session_state.get("email_override_recipient")
        or latest["claims"].get("recipient_email", "")
    )
    include_qr = bool(st.session_state.get("email_attach_qr", True))
    cfg = get_smtp_config()
    result = send_certificate_email(
        config=cfg,
        recipient_email=recipient,
        credential={**latest["claims"], "kid": latest["kid"], "payload_digest": latest["payload_digest"]},
        verify_url=latest["verify_url"],
        pdf_bytes=latest["pdf_bytes"],
        qr_png_bytes=latest["qr_png"] if include_qr else None,
    )
    st.session_state["last_email_result"] = {
        "trigger": trigger_label,
        "result": result,
    }


def render_email_dispatch_banner() -> None:
    """Display the latest SMTP email delivery result if one exists."""
    payload = st.session_state.get("last_email_result")
    if not payload:
        return
    res: EmailDispatchResult = payload["result"]
    trigger: str = payload["trigger"]
    if res.sent:
        st.success(f"Email Sent ({trigger}): {res.message}")
    else:
        st.warning(f"Email Not Sent ({trigger}): {res.error or res.message}")


def evaluate_credential(
    *,
    raw_input: str,
    source: str,
    keypair: KeyPairInfo,
    ledger: CredentialLedger,
    record_event: bool = True,
    increment_scan: bool = True,
) -> dict[str, Any]:
    """Run stateless Ed25519 + SHA-256 verification followed by SQLite ledger check."""
    token = extract_token_from_input(raw_input)
    crypto_res: VerificationResult = verify_jws(token, keypair.public_key)

    jti = crypto_res.payload.get("jti") if crypto_res.payload else None
    ledger_row = ledger.get_credential(jti) if jti else None

    if not crypto_res.valid_signature or not crypto_res.digest_match:
        outcome = "TAMPERED_OR_INVALID"
        ledger_status = ledger_row["status"] if ledger_row else "UNKNOWN"
        detail = crypto_res.error or "Cryptographic signature or digest check failed."
    elif crypto_res.expired:
        outcome = "EXPIRED"
        ledger_status = ledger_row["status"] if ledger_row else "NOT_FOUND"
        detail = crypto_res.error or "Credential expired."
    elif ledger_row is None:
        outcome = "NOT_FOUND"
        ledger_status = "NOT_FOUND"
        detail = "Cryptographically valid signature, but credential ID is not in local ledger."
    elif ledger_row["status"] == "REVOKED":
        outcome = "REVOKED"
        ledger_status = "REVOKED"
        detail = f"Revoked at {ledger_row.get('revoked_at')}: {ledger_row.get('revocation_reason')}"
    else:
        outcome = "VERIFIED"
        ledger_status = "ACTIVE"
        detail = "Ed25519 signature valid, SHA-256 digest matched, ledger status ACTIVE."

    if record_event:
        updated_row = ledger.record_verification_event(
            jti=jti if ledger_row else None,
            source=source,
            crypto_valid=bool(
                crypto_res.valid_signature
                and crypto_res.digest_match
                and not crypto_res.expired
            ),
            ledger_status=ledger_status,
            outcome=outcome,
            detail=detail,
            increment_scan=increment_scan and ledger_row is not None,
        )
        if updated_row is not None:
            ledger_row = updated_row

    return {
        "token": token,
        "crypto": crypto_res,
        "ledger": ledger_row,
        "outcome": outcome,
        "detail": detail,
    }


def render_verification_report(report: dict[str, Any]) -> None:
    """Render the two-layer verification verdict, metadata, and decoded claims."""
    outcome: str = report["outcome"]
    crypto: VerificationResult = report["crypto"]
    ledger_row: dict[str, Any] | None = report["ledger"]
    payload: dict[str, Any] = crypto.payload or {}

    esc_name = html.escape(str(payload.get("recipient_name", "Unknown")))
    esc_title = html.escape(str(payload.get("credential_title", "Credential")))
    esc_jti = html.escape(str(payload.get("jti", "N/A")))
    esc_detail = html.escape(str(report["detail"]))

    if outcome == "VERIFIED":
        st.markdown(
            f"""
            <div class="verdict-active">
                <strong>VERIFIED &amp; ACTIVE</strong> —
                {esc_name} ·
                <em>{esc_title}</em>
                <div class="mono-label">ID: {esc_jti} · {esc_detail}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif outcome == "REVOKED":
        st.markdown(
            f"""
            <div class="verdict-revoked">
                <strong>CREDENTIAL REVOKED</strong> —
                Cryptographic signature is authentic, but the credential was revoked in the ledger.
                <div class="mono-label">ID: {esc_jti} · {esc_detail}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif outcome in {"EXPIRED", "NOT_FOUND"}:
        st.markdown(
            f"""
            <div class="verdict-warn">
                <strong>{html.escape(outcome.replace('_', ' '))}</strong> — {esc_detail}
                <div class="mono-label">ID: {esc_jti}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"""
            <div class="verdict-invalid">
                <strong>CRYPTOGRAPHIC VERIFICATION FAILED</strong> — {esc_detail}
            </div>
            """,
            unsafe_allow_html=True,
        )

    col_l, col_r = st.columns(2)
    with col_l:
        st.markdown("#### Layer 1 · Stateless Cryptography (Ed25519 + SHA-256)")
        st.write(
            {
                "Ed25519 Signature Valid": crypto.valid_signature,
                "SHA-256 Digest Match": crypto.digest_match,
                "Expired": crypto.expired,
                "Signing Key ID (kid)": crypto.header.get("kid", "N/A"),
                "Algorithm": crypto.header.get("alg", "N/A"),
                "Token Digest": crypto.token_digest or "N/A",
                "Recomputed Digest": crypto.computed_digest or "N/A",
            }
        )

    with col_r:
        st.markdown("#### Layer 2 · Real-Time Revocation Ledger (SQLite)")
        if ledger_row:
            st.write(
                {
                    "Credential ID (jti)": ledger_row["jti"],
                    "Ledger Status": ledger_row["status"],
                    "Issued At": ledger_row["issued_at"],
                    "Expires At": ledger_row["expires_at"] or "Non-expiring",
                    "Scan Count": ledger_row["scan_count"],
                    "Last Verified": ledger_row["last_verified_at"] or "Never",
                    "Revocation Reason": ledger_row["revocation_reason"] or "—",
                }
            )
        else:
            st.info("No matching credential record found in `data/credentials_ledger.db`.")

    if payload:
        with st.expander("Inspect Decoded JWS Header & Claims", expanded=False):
            st.json({"header": crypto.header, "payload": payload})


def tamper_jws_payload(token: str) -> str:
    """Mutate a single character in the JWS payload segment to demonstrate tamper detection."""
    parts = token.strip().split(".")
    if len(parts) != 3 or not parts[1]:
        return token + "X"
    mid = len(parts[1]) // 2
    orig_char = parts[1][mid]
    replacement = "A" if orig_char != "A" else "B"
    tampered_payload = parts[1][:mid] + replacement + parts[1][mid + 1 :]
    return f"{parts[0]}.{tampered_payload}.{parts[2]}"


def main() -> None:
    keypair, ledger = get_runtime_services()

    st.title("T&D Cryptographic QR Certification Authority")
    st.caption(
        "Tamper-evident digital certificates & skill badges · Ed25519 (EdDSA) · "
        "Canonical SHA-256 · Level-Q QR · Monochrome Vector PDF · SQLite Revocation Ledger"
    )

    # Handle URL query parameter `?t=<jws>` auto-verification
    query_token = st.query_params.get("t", "")
    if isinstance(query_token, list):
        query_token = query_token[0] if query_token else ""
    query_token = query_token.strip()

    if query_token:
        token_fingerprint = hashlib.sha256(query_token.encode("utf-8")).hexdigest()
        already_logged = (
            st.session_state.get("last_auto_verified_hash") == token_fingerprint
        )
        auto_report = evaluate_credential(
            raw_input=query_token,
            source="URL_PARAM",
            keypair=keypair,
            ledger=ledger,
            record_event=not already_logged,
            increment_scan=not already_logged,
        )
        if not already_logged:
            st.session_state["last_auto_verified_hash"] = token_fingerprint
            st.session_state["last_auto_report"] = auto_report

        with st.container(border=True):
            hdr_col, btn_col = st.columns([5, 1])
            hdr_col.subheader("Auto-Verification via URL Query Parameter (?t=...)")
            if btn_col.button("Clear ?t= Param", width="stretch"):
                st.query_params.clear()
                st.session_state.pop("last_auto_verified_hash", None)
                st.rerun()
            render_verification_report(auto_report)

    tab_issue, tab_verify, tab_ledger, tab_keys = st.tabs(
        [
            "1 · Issue Credential",
            "2 · Verify Credential",
            "3 · Revocation & Ledger",
            "4 · Keys & Architecture",
        ]
    )

    # ------------------------------------------------------------------
    # TAB 1: ISSUE CREDENTIAL
    # ------------------------------------------------------------------
    with tab_issue:
        st.subheader("Issue Tamper-Evident Certificate or Skill Badge")
        with st.form("issue_credential_form"):
            c1, c2 = st.columns(2)
            with c1:
                recipient_name = st.text_input(
                    "Recipient Full Name",
                    value="Ada Lovelace",
                )
                recipient_email = st.text_input(
                    "Recipient Email",
                    value="ada.lovelace@enterprise.example",
                )
                credential_title = st.text_input(
                    "Certificate / Skill Badge Title",
                    value="Applied Cryptographic Systems & Zero-Trust Engineering",
                )
                skills_raw = st.text_input(
                    "Verified Skills (comma-separated)",
                    value="Ed25519 Signatures, JWS Verification, Key Management, Threat Modeling",
                )

            with c2:
                credential_type = st.selectbox(
                    "Credential Type",
                    options=["Certificate", "Skill Badge"],
                )
                competency_level = st.selectbox(
                    "Competency Level",
                    options=["Foundational", "Practitioner", "Specialist", "Architect"],
                    index=2,
                )
                issuer_name = st.text_input(
                    "Issuing Authority",
                    value="T&D Operations Authority",
                )
                c2a, c2b = st.columns(2)
                validity_days = c2a.number_input(
                    "Validity (days, 0 = Non-Expiring)",
                    min_value=0,
                    max_value=3650,
                    value=365,
                )
                base_url = c2b.text_input(
                    "Verification Base URL",
                    value="http://localhost:8501",
                )

            auto_email_on_issue = st.checkbox(
                "Auto-email signed PDF certificate to recipient immediately after generation (uses SMTP settings below)",
                value=SMTPConfig.from_env().is_configured(),
                key="auto_email_on_issue_chk",
            )

            submitted = st.form_submit_button(
                "Sign & Issue Credential", type="primary", width="stretch"
            )

        env_smtp = SMTPConfig.from_env()
        with st.expander(
            f"SMTP Email Delivery Configuration ({'Configured' if get_smtp_config().is_configured() else 'Setup Required'})",
            expanded=False,
        ):
            s1, s2, s3 = st.columns([2, 1, 1])
            s1.text_input(
                "SMTP Host",
                value=env_smtp.host,
                placeholder="smtp.gmail.com or smtp.office365.com",
                key="smtp_host",
            )
            s2.number_input(
                "SMTP Port",
                min_value=1,
                max_value=65535,
                value=env_smtp.port,
                key="smtp_port",
            )
            s3.selectbox(
                "Transport Security",
                options=["STARTTLS", "SSL", "NONE"],
                index=["STARTTLS", "SSL", "NONE"].index(env_smtp.security_mode)
                if env_smtp.security_mode in {"STARTTLS", "SSL", "NONE"}
                else 0,
                key="smtp_security",
            )
            s4, s5, s6 = st.columns(3)
            s4.text_input(
                "SMTP Username",
                value=env_smtp.username,
                placeholder="issuer@company.com",
                key="smtp_username",
            )
            s5.text_input(
                "SMTP Password / App Password",
                value=env_smtp.password,
                type="password",
                key="smtp_password",
            )
            s6.text_input(
                "Sender From Email",
                value=env_smtp.sender_email,
                placeholder="certifications@company.com",
                key="smtp_sender",
            )
            opt1, opt2 = st.columns(2)
            opt1.checkbox(
                "Auto-email certificate right after PDF download",
                value=env_smtp.is_configured(),
                key="auto_email_on_download",
            )
            opt2.checkbox(
                "Attach Level-Q QR badge PNG alongside PDF",
                value=True,
                key="email_attach_qr",
            )

        if submitted:
            if not recipient_name.strip() or not recipient_email.strip() or not credential_title.strip():
                st.error("Recipient Name, Email, and Credential Title are required.")
            else:
                skills = [s.strip() for s in skills_raw.split(",") if s.strip()]
                issued = sign_credential(
                    keypair=keypair,
                    recipient_name=recipient_name,
                    recipient_email=recipient_email,
                    credential_title=credential_title,
                    credential_type=credential_type,
                    competency_level=competency_level,
                    skills=skills,
                    issuer=issuer_name,
                    validity_days=int(validity_days),
                )
                verify_url = build_verification_url(base_url, issued.jws_token)
                qr_png = generate_qr_png(verify_url)
                pdf_bytes = generate_certificate_pdf(
                    {
                        **issued.claims,
                        "kid": issued.kid,
                        "payload_digest": issued.payload_digest,
                        "expires_at": issued.expires_at,
                    },
                    qr_png,
                )
                ledger.record_issuance(
                    jti=issued.jti,
                    recipient_name=issued.claims["recipient_name"],
                    recipient_email=issued.claims["recipient_email"],
                    credential_title=issued.claims["credential_title"],
                    credential_type=issued.claims["credential_type"],
                    competency_level=issued.claims["competency_level"],
                    skills=issued.claims["skills"],
                    issuer=issued.claims["iss"],
                    kid=issued.kid,
                    payload_digest=issued.payload_digest,
                    jws_token=issued.jws_token,
                    issued_at=issued.issued_at,
                    expires_at=issued.expires_at,
                )
                st.session_state["last_base_url"] = base_url
                st.session_state["email_override_recipient"] = issued.claims["recipient_email"]
                st.session_state["latest_issued"] = {
                    "jti": issued.jti,
                    "kid": issued.kid,
                    "claims": issued.claims,
                    "canonical_json_str": issued.canonical_json_str,
                    "payload_digest": issued.payload_digest,
                    "jws_token": issued.jws_token,
                    "verify_url": verify_url,
                    "qr_png": qr_png,
                    "pdf_bytes": pdf_bytes,
                }
                st.success(f"Credential **{issued.jti}** signed with Ed25519 and recorded as ACTIVE.")
                if auto_email_on_issue:
                    dispatch_latest_email_if_enabled(trigger_label="Auto-send on Issue")

        latest = st.session_state.get("latest_issued")
        if latest:
            st.divider()
            st.markdown(f"### Issued Bundle · `{latest['jti']}`")
            render_email_dispatch_banner()
            left, right = st.columns([1, 2])
            with left:
                st.image(
                    latest["qr_png"],
                    caption="Level-Q (25% ECC) Verification QR",
                    width=240,
                )
                st.download_button(
                    label="Download QR Badge (PNG)",
                    data=latest["qr_png"],
                    file_name=f"{latest['jti']}_qr.png",
                    mime="image/png",
                    width="stretch",
                )
                st.download_button(
                    label="Download Monochrome Certificate (PDF)",
                    data=latest["pdf_bytes"],
                    file_name=f"{latest['jti']}.pdf",
                    mime="application/pdf",
                    type="primary",
                    width="stretch",
                    on_click=dispatch_latest_email_if_enabled,
                    kwargs={"trigger_label": "Post-Download Auto-Email", "require_download_toggle": True},
                )
                st.text_input(
                    "Recipient Email for Certificate Delivery",
                    key="email_override_recipient",
                )
                if st.button(
                    "Email Certificate Now (SMTP)",
                    key="send_latest_email_btn",
                    width="stretch",
                ):
                    dispatch_latest_email_if_enabled(trigger_label="Manual SMTP Dispatch")
                    st.rerun()

            with right:
                st.markdown("**Verification URL (`?t=<jws>`)**")
                st.code(latest["verify_url"], language="text")
                st.markdown(
                    f"[Open Auto-Verification Link (?t=...)](?t={latest['jws_token']})"
                )
                st.markdown("**Compact EdDSA JWS Token**")
                st.code(latest["jws_token"], language="text")
                st.markdown("**SHA-256 Payload Digest**")
                st.code(latest["payload_digest"], language="text")
                with st.expander("Canonical JSON Payload"):
                    st.json(json.loads(latest["canonical_json_str"]))

    # ------------------------------------------------------------------
    # TAB 2: VERIFY CREDENTIAL
    # ------------------------------------------------------------------
    with tab_verify:
        st.subheader("Stateless Cryptographic + Live Ledger Verification")
        v_col1, v_col2 = st.columns(2)

        with v_col1:
            st.markdown("#### Option A · Upload QR Image (PNG / JPG)")
            uploaded_qr = st.file_uploader(
                "Decode QR badge with OpenCV & NumPy",
                type=["png", "jpg", "jpeg"],
                key="qr_uploader",
            )
            if uploaded_qr is not None:
                img_bytes = uploaded_qr.getvalue()
                decoded_list = decode_qr_from_image_bytes(img_bytes)
                if not decoded_list:
                    st.error("OpenCV could not detect a valid QR code in the uploaded image.")
                else:
                    decoded_text = decoded_list[0]
                    st.success("QR decoded successfully via OpenCV QRCodeDetector.")
                    st.code(decoded_text, language="text")
                    if st.button(
                        "Verify Decoded QR Credential",
                        type="primary",
                        key="verify_qr_btn",
                        width="stretch",
                    ):
                        st.session_state["verify_report"] = evaluate_credential(
                            raw_input=decoded_text,
                            source="QR_IMAGE",
                            keypair=keypair,
                            ledger=ledger,
                        )

        with v_col2:
            st.markdown("#### Option B · Paste JWS Token or Verification URL")
            default_token = st.session_state.get("manual_jws_input", "")
            manual_input = st.text_area(
                "JWS Token or ?t=<jws> URL",
                value=default_token,
                height=135,
                placeholder="eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6Ii4uLiJ9...",
                key="manual_jws_textarea",
            )
            b1, b2 = st.columns(2)
            if b1.button(
                "Verify Token / URL",
                type="primary",
                key="verify_manual_btn",
                width="stretch",
            ):
                st.session_state["manual_jws_input"] = manual_input
                st.session_state["verify_report"] = evaluate_credential(
                    raw_input=manual_input,
                    source="MANUAL_JWS",
                    keypair=keypair,
                    ledger=ledger,
                )

            all_creds_for_demo = ledger.list_credentials()
            if all_creds_for_demo and b2.button(
                "Simulate 1-Char Payload Tamper",
                key="tamper_sim_btn",
                width="stretch",
            ):
                sample_jws = all_creds_for_demo[0]["jws_token"]
                tampered = tamper_jws_payload(sample_jws)
                st.session_state["manual_jws_input"] = tampered
                st.session_state["verify_report"] = evaluate_credential(
                    raw_input=tampered,
                    source="MANUAL_JWS",
                    keypair=keypair,
                    ledger=ledger,
                )
                st.rerun()

        if st.session_state.get("verify_report"):
            st.divider()
            render_verification_report(st.session_state["verify_report"])

    # ------------------------------------------------------------------
    # TAB 3: REVOCATION & LEDGER
    # ------------------------------------------------------------------
    with tab_ledger:
        st.subheader("SQLite Credential Ledger & Real-Time Revocation")
        metrics = ledger.get_metrics()
        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Total Issued", metrics["total_issued"])
        m2.metric("Active", metrics["active_count"])
        m3.metric("Revoked", metrics["revoked_count"])
        m4.metric("Total QR Scans", metrics["total_scans"])
        m5.metric("Audit Events", metrics["total_verifications"])

        f1, f2 = st.columns([3, 1])
        search_q = f1.text_input(
            "Search by Credential ID, Recipient, or Title",
            placeholder="CERT-2026... or recipient name",
        )
        status_filter = f2.selectbox(
            "Filter Status",
            options=["ALL", "ACTIVE", "REVOKED"],
        )

        rows = ledger.list_credentials(
            status_filter=None if status_filter == "ALL" else status_filter,
            search=search_q,
        )

        if not rows:
            st.info("No credentials match the current filter. Issue one in Tab 1.")
        else:
            table_rows = [
                {
                    "Credential ID": r["jti"],
                    "Status": r["status"],
                    "Recipient": r["recipient_name"],
                    "Title": r["credential_title"],
                    "Type": r["credential_type"],
                    "Level": r["competency_level"],
                    "Scans": r["scan_count"],
                    "Issued At": r["issued_at"],
                    "Last Verified": r["last_verified_at"] or "—",
                }
                for r in rows
            ]
            st.dataframe(table_rows, width="stretch", hide_index=True)

            st.divider()
            st.markdown("#### Manage Selected Credential")
            selected_jti = st.selectbox(
                "Select Credential ID",
                options=[r["jti"] for r in rows],
            )
            selected = ledger.get_credential(selected_jti)
            if selected:
                act_l, act_r = st.columns([2, 1])
                with act_l:
                    if selected["status"] == "ACTIVE":
                        reason = st.text_input(
                            "Revocation Reason",
                            value="Superseded or administrative revocation by T&D Operations",
                            key=f"reason_{selected_jti}",
                        )
                        if st.button(
                            f"Revoke {selected_jti}",
                            type="primary",
                            key=f"revoke_{selected_jti}",
                        ):
                            ledger.revoke_credential(selected_jti, reason)
                            st.warning(f"Credential {selected_jti} marked REVOKED.")
                            st.rerun()
                    else:
                        st.error(
                            f"REVOKED at {selected.get('revoked_at')} — "
                            f"Reason: {selected.get('revocation_reason')}"
                        )
                        if st.button(
                            f"Reinstate {selected_jti} to ACTIVE",
                            key=f"reinstate_{selected_jti}",
                        ):
                            ledger.reinstate_credential(selected_jti)
                            st.success(f"Credential {selected_jti} reinstated to ACTIVE.")
                            st.rerun()

                with act_r:
                    regen_url = build_verification_url(
                        st.session_state.get("last_base_url", "http://localhost:8501"),
                        selected["jws_token"],
                    )
                    regen_qr = generate_qr_png(regen_url)
                    regen_pdf = generate_certificate_pdf(selected, regen_qr)
                    st.download_button(
                        "Download PDF Certificate",
                        data=regen_pdf,
                        file_name=f"{selected_jti}.pdf",
                        mime="application/pdf",
                        width="stretch",
                    )
                    st.download_button(
                        "Download QR PNG",
                        data=regen_qr,
                        file_name=f"{selected_jti}_qr.png",
                        mime="image/png",
                        width="stretch",
                    )
                    if st.button(
                        "Email PDF Certificate",
                        key=f"email_ledger_{selected_jti}",
                        width="stretch",
                    ):
                        res = send_certificate_email(
                            config=get_smtp_config(),
                            recipient_email=selected["recipient_email"],
                            credential=selected,
                            verify_url=regen_url,
                            pdf_bytes=regen_pdf,
                            qr_png_bytes=regen_qr,
                        )
                        if res.sent:
                            st.success(res.message)
                        else:
                            st.warning(res.error or res.message)
                    if st.button(
                        "Load into Verify Tab",
                        key=f"load_verify_{selected_jti}",
                        width="stretch",
                    ):
                        st.session_state["manual_jws_input"] = selected["jws_token"]
                        st.session_state["verify_report"] = evaluate_credential(
                            raw_input=selected["jws_token"],
                            source="MANUAL_JWS",
                            keypair=keypair,
                            ledger=ledger,
                        )
                        st.info("Loaded into Tab 2 (Verify Credential).")

        with st.expander("Recent Verification Audit Logs", expanded=False):
            logs = ledger.get_audit_logs(limit=50)
            if logs:
                st.dataframe(logs, width="stretch", hide_index=True)
            else:
                st.caption("No verification events logged yet.")

    # ------------------------------------------------------------------
    # TAB 4: KEYS & ARCHITECTURE
    # ------------------------------------------------------------------
    with tab_keys:
        st.subheader("Ed25519 Keypair & Cryptographic Architecture")
        k1, k2 = st.columns([3, 2])
        with k1:
            st.markdown("#### Active Issuer Public Key (SPKI PEM)")
            st.write(
                {
                    "Key ID (kid)": keypair.kid,
                    "Curve / Algorithm": "Ed25519 / EdDSA (RFC 8032)",
                    "Raw Public Key (Hex)": keypair.public_raw_hex,
                    "QR Error Correction": "Level Q (25% recovery capacity)",
                    "Ledger Path": str(LEDGER_DB_PATH.relative_to(BASE_DIR)),
                }
            )
            st.code(keypair.public_pem.decode("utf-8"), language="pem")
            st.download_button(
                "Download Public Key (PEM)",
                data=keypair.public_pem,
                file_name=f"ed25519_{keypair.kid}_public.pem",
                mime="application/x-pem-file",
            )

        with k2:
            st.markdown("#### Key Rotation (Admin)")
            st.warning(
                "Rotating the Ed25519 keypair generates a new private/public PEM pair. "
                "Previously issued JWS credentials signed by the old key will fail "
                "stateless verification against the new public key."
            )
            confirm_rotate = st.checkbox(
                "I understand existing tokens will no longer verify against the new key"
            )
            if st.button(
                "Rotate Ed25519 Keypair",
                disabled=not confirm_rotate,
                width="stretch",
            ):
                new_kp = generate_keypair_files(KEYS_DIR, overwrite=True)
                st.success(f"Rotated keypair. New Key ID: {new_kp.kid}")
                st.rerun()

        st.divider()
        st.markdown("#### System Architecture & Documentation")
        if ARCH_IMG_PATH.exists():
            st.image(
                str(ARCH_IMG_PATH),
                caption="T&D Cryptographic QR Certification Authority — End-to-End Architecture",
                width="stretch",
            )

        doc_col1, doc_col2 = st.columns([2, 1])
        with doc_col1:
            st.markdown("#### Verification Pipeline")
            st.code(
                """1. Canonical JSON (sorted keys, UTF-8, compact separators)
2. SHA-256 Digest embedded inside `digest` claim
3. Ed25519 (EdDSA) JWS Compact Serialization -> `<header>.<payload>.<sig>`
4. Verification URL `https://host/?t=<jws>` encoded as Level-Q QR PNG
5. Monochrome Landscape A4 Vector PDF Certificate + QR Compositor
6. Dual-Layer Verification:
     [A] Stateless Ed25519 + SHA-256 check (detects any 1-bit payload tampering)
     [B] Real-time SQLite Ledger lookup (enforces ACTIVE vs REVOKED + scan telemetry)""",
                language="text",
            )
        with doc_col2:
            st.markdown("#### Technical Case Study & Research")
            if CASE_STUDY_PDF_PATH.exists():
                st.download_button(
                    "Download Case Study (PDF)",
                    data=CASE_STUDY_PDF_PATH.read_bytes(),
                    file_name="qr_cert_case_study.pdf",
                    mime="application/pdf",
                    type="primary",
                    width="stretch",
                )
            st.markdown(
                """
- **Bernstein et al. (2011/2012):** *High-speed high-security signatures* (Ed25519)
- **Brendel et al. (IEEE S&P 2021):** *The Provable Security of Ed25519*
- **Jonderko & Wodo (arXiv:2607.08383):** *Secure QR Codes via EdDSA & CBOR*
- **Standards:** RFC 8032, RFC 7515 (JWS), RFC 8037, RFC 8785 (JCS), NIST FIPS 180-4, ISO/IEC 18004, W3C VC v2.0
                """
            )


if __name__ == "__main__":
    main()
