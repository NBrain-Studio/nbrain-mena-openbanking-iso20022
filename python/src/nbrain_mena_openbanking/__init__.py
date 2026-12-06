"""MENA Open Banking, Instant Payment Rails & Interbank ISO 20022 Clearing SDK.

Covers:
- Saudi SAMA Open Banking KSA (AIS/PIS scope & FAPI detached JWS alg=PS256/ES256 header audit, rejecting alg=none/HS256) + SARIE.
- UAE CBUAE Al Etihad Payments (Aani) instant proxy/IBAN rail validation & per-transfer limit checks.
- Egypt CBE Instant Payment Network (IPN / InstaPay handle@instapay) alias & statutory limit checks.
- ISO 20022 pacs.008.001.10 (FIToFICustomerCreditTransferV10) deterministic XML builder with 2/3-decimal currency precision.
- XXE-safe ISO 20022 camt.053.001.10 (BankToCustomerStatementV10) minor-unit statement reconciler.

Engineered by Eng. Nadeem Mohamed Badr El-Din (https://nadeembadr.com) at NBrain (https://nbra.in).
"""
from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from decimal import ROUND_HALF_UP, Decimal
from html import escape

__all__ = [
    "iban_mod97_ok",
    "validate_instapay_transfer",
    "validate_uae_aani_transfer",
    "audit_sama_fapi_consent",
    "build_pacs008_xml",
    "reconcile_camt053_xml",
]

IBAN_LEN = {"SA": 24, "AE": 23, "EG": 29, "BH": 22, "KW": 30, "QA": 29, "OM": 23, "JO": 30}
CCY_DEC = {"SAR": 2, "AED": 2, "EGP": 2, "QAR": 2, "BHD": 3, "KWD": 3, "OMR": 3, "JOD": 3}
SAMA_SCOPES = {
    "ReadAccountsBasic", "ReadAccountsDetail", "ReadBalances",
    "ReadBeneficiariesDetail", "ReadTransactionsBasic", "ReadTransactionsDetail",
    "ManageDomesticPayments", "ManageDomesticScheduledPayments",
}
_UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
_BIC_RE = re.compile(r"^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$")


def _to_minor(amount, dec: int) -> int:
    d = Decimal(str(amount).strip())
    if d.is_nan() or d < 0:
        raise ValueError(f"Invalid non-negative amount: {amount!r}")
    q = d.quantize(Decimal(1).scaleb(-dec), rounding=ROUND_HALF_UP)
    return int((q * (10 ** dec)).to_integral_value(rounding=ROUND_HALF_UP))


def _fmt_minor(m: int, dec: int) -> str:
    sign = "-" if m < 0 else ""
    a = abs(m)
    s = 10 ** dec
    return f"{sign}{a // s}.{a % s:0{dec}d}"


def iban_mod97_ok(iban: str) -> bool:
    s = re.sub(r"\s+", "", str(iban).upper())
    if len(s) < 15 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", s):
        return False
    cc = s[:2]
    if cc in IBAN_LEN and len(s) != IBAN_LEN[cc]:
        return False
    rearr = s[4:] + s[:4]
    rem = 0
    for ch in rearr:
        val = str(ord(ch) - 55) if ch.isalpha() else ch
        for d in val:
            rem = (rem * 10 + int(d)) % 97
    return rem == 1


def validate_instapay_transfer(ipa_or_iban: str, amount_egp, per_tx_cap_egp="70000.00") -> dict:
    """Validates Egypt CBE IPN InstaPay Address (handle@instapay or EG IBAN) and per-transaction cap."""
    target = str(ipa_or_iban).strip()
    amt_m = _to_minor(amount_egp, 2)
    cap_m = _to_minor(per_tx_cap_egp, 2)
    errors = []
    if "@" in target:
        ok_alias = bool(re.fullmatch(r"[a-z0-9._\-]{3,50}@instapay", target.lower()))
        if not ok_alias:
            errors.append("INVALID_INSTAPAY_IPA_ALIAS")
        rail_id_type = "IPA"
    else:
        if not (target.upper().startswith("EG") and iban_mod97_ok(target)):
            errors.append("INVALID_EGYPT_IBAN")
        rail_id_type = "IBAN"
    if amt_m <= 0:
        errors.append("ZERO_AMOUNT")
    if amt_m > cap_m:
        errors.append("EXCEEDS_CBE_IPN_SINGLE_TX_LIMIT")
    return {"rail": "EG_CBE_IPN_INSTAPAY", "id_type": rail_id_type, "amount": _fmt_minor(amt_m, 2), "valid": len(errors) == 0, "errors": errors}


def validate_uae_aani_transfer(proxy_or_iban: str, amount_aed, per_tx_cap_aed="50000.00") -> dict:
    """Validates UAE CBUAE Al Etihad Payments (Aani) mobile proxy (+9715XXXXXXXX) or AE IBAN."""
    target = re.sub(r"\s+", "", str(proxy_or_iban))
    amt_m = _to_minor(amount_aed, 2)
    cap_m = _to_minor(per_tx_cap_aed, 2)
    errors = []
    if target.startswith("+"):
        if not re.fullmatch(r"\+9715\d{8}", target):
            errors.append("INVALID_UAE_MOBILE_PROXY")
        id_type = "MOBILE_PROXY"
    else:
        if not (target.upper().startswith("AE") and iban_mod97_ok(target)):
            errors.append("INVALID_UAE_IBAN")
        id_type = "IBAN"
    if amt_m <= 0:
        errors.append("ZERO_AMOUNT")
    if amt_m > cap_m:
        errors.append("EXCEEDS_AANI_FAST_PAYMENT_LIMIT")
    return {"rail": "AE_CBUAE_AANI", "id_type": id_type, "amount": _fmt_minor(amt_m, 2), "valid": len(errors) == 0, "errors": errors}


def audit_sama_fapi_consent(permissions: list[str], detached_jws: str, expires_at_iso: str, now_iso: str = "2026-12-06T00:00:00Z") -> dict:
    """Audits Saudi SAMA Open Banking AIS/PIS consent scopes & FAPI 1.0 Advanced detached JWS header."""
    errors = []
    if not permissions:
        errors.append("EMPTY_PERMISSIONS")
    unknown = [p for p in permissions if p not in SAMA_SCOPES]
    if unknown:
        errors.append("UNKNOWN_SAMA_PERMISSION")
    if str(expires_at_iso) <= str(now_iso):
        errors.append("CONSENT_EXPIRED")

    parts = str(detached_jws).split(".")
    if len(parts) != 3 or parts[1] != "" or not parts[0] or not parts[2]:
        errors.append("MALFORMED_DETACHED_JWS")
    else:
        try:
            pad = "=" * ((4 - len(parts[0]) % 4) % 4)
            hdr = json.loads(base64.urlsafe_b64decode(parts[0] + pad).decode("utf-8"))
            if hdr.get("alg") not in ("PS256", "ES256"):
                errors.append("FAPI_DISALLOWED_JWS_ALG")
            if not hdr.get("kid"):
                errors.append("MISSING_JWS_KID")
        except Exception:
            errors.append("INVALID_JWS_HEADER_JSON")
    return {"framework": "SA_SAMA_OPEN_BANKING_FAPI", "compliant": len(errors) == 0, "errors": errors}


def build_pacs008_xml(
    msg_id: str,
    created_iso: str,
    uetr: str,
    settlement_date: str,
    amount,
    currency: str,
    debtor_name: str,
    debtor_iban: str,
    debtor_bic: str,
    creditor_name: str,
    creditor_iban: str,
    creditor_bic: str,
    clearing_system: str = "SARIE",
) -> str:
    """Builds a schema-clean ISO 20022 pacs.008.001.10 interbank clearing message."""
    ccy = currency.upper()
    dec = CCY_DEC[ccy]
    amt_str = _fmt_minor(_to_minor(amount, dec), dec)
    if not _UUID4_RE.match(uetr):
        raise ValueError("UETR must be a valid RFC 4122 UUIDv4")
    if not (_BIC_RE.match(debtor_bic) and _BIC_RE.match(creditor_bic)):
        raise ValueError("Invalid debtor or creditor BICFI")
    if not (iban_mod97_ok(debtor_iban) and iban_mod97_ok(creditor_iban)):
        raise ValueError("Invalid debtor or creditor IBAN MOD-97")

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.10">'
        "<FIToFICstmrCdtTrf>"
        f"<GrpHdr><MsgId>{escape(msg_id)}</MsgId><CreDtTm>{escape(created_iso)}</CreDtTm>"
        "<NbOfTxs>1</NbOfTxs>"
        f"<SttlmInf><SttlmMtd>CLRG</SttlmMtd><ClrSys><Prtry>{escape(clearing_system)}</Prtry></ClrSys></SttlmInf>"
        "</GrpHdr>"
        "<CdtTrfTxInf>"
        f"<PmtId><EndToEndId>{escape(msg_id)}-E2E</EndToEndId><UETR>{escape(uetr.lower())}</UETR></PmtId>"
        f'<IntrBkSttlmAmt Ccy="{ccy}">{amt_str}</IntrBkSttlmAmt>'
        f"<IntrBkSttlmDt>{escape(settlement_date)}</IntrBkSttlmDt>"
        "<ChrgBr>SLEV</ChrgBr>"
        f"<Dbtr><Nm>{escape(debtor_name)}</Nm></Dbtr>"
        f"<DbtrAcct><Id><IBAN>{escape(debtor_iban.replace(' ', ''))}</IBAN></Id></DbtrAcct>"
        f"<DbtrAgt><FinInstnId><BICFI>{escape(debtor_bic)}</BICFI></FinInstnId></DbtrAgt>"
        f"<CdtrAgt><FinInstnId><BICFI>{escape(creditor_bic)}</BICFI></FinInstnId></CdtrAgt>"
        f"<Cdtr><Nm>{escape(creditor_name)}</Nm></Cdtr>"
        f"<CdtrAcct><Id><IBAN>{escape(creditor_iban.replace(' ', ''))}</IBAN></Id></CdtrAcct>"
        "</CdtTrfTxInf>"
        "</FIToFICstmrCdtTrf></Document>"
    )


def reconcile_camt053_xml(xml_text: str) -> dict:
    """XXE-safe ISO 20022 camt.053.001.10 statement parser & exact minor-unit balance reconciler."""
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise ValueError("XXE_DOCTYPE_FORBIDDEN")
    root = ET.fromstring(xml_text)

    def strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1]

    stmt = next((el for el in root.iter() if strip_ns(el.tag) == "Stmt"), None)
    if stmt is None:
        raise ValueError("Missing <Stmt> element in camt.053")

    ccy = None
    opbd_m = None
    clbd_m = None
    credits_m = 0
    debits_m = 0
    entry_count = 0

    for child in stmt:
        cname = strip_ns(child.tag)
        if cname == "Bal":
            btype = None
            amt_val = None
            amt_ccy = None
            ind = None
            for sub in child.iter():
                sn = strip_ns(sub.tag)
                if sn == "Cd" and sub.text in ("OPBD", "CLBD"):
                    btype = sub.text
                elif sn == "Amt" and sub.text:
                    amt_val = sub.text.strip()
                    amt_ccy = sub.attrib.get("Ccy")
                elif sn == "CdtDbtInd" and sub.text:
                    ind = sub.text.strip()
            if btype and amt_val and amt_ccy:
                ccy = ccy or amt_ccy.upper()
                dec = CCY_DEC[ccy]
                signed = _to_minor(amt_val, dec) * (-1 if ind == "DBIT" else 1)
                if btype == "OPBD":
                    opbd_m = signed
                elif btype == "CLBD":
                    clbd_m = signed
        elif cname == "Ntry":
            amt_el = next((x for x in child if strip_ns(x.tag) == "Amt"), None)
            ind_el = next((x for x in child if strip_ns(x.tag) == "CdtDbtInd"), None)
            if amt_el is not None and ind_el is not None and amt_el.text and ind_el.text:
                ccy = ccy or amt_el.attrib.get("Ccy", "SAR").upper()
                dec = CCY_DEC[ccy]
                m = _to_minor(amt_el.text, dec)
                if ind_el.text.strip() == "CRDT":
                    credits_m += m
                else:
                    debits_m += m
                entry_count += 1

    if ccy is None or opbd_m is None or clbd_m is None:
        raise ValueError("Incomplete camt.053 OPBD/CLBD balances")
    dec = CCY_DEC[ccy]
    computed_clbd = opbd_m + credits_m - debits_m
    return {
        "currency": ccy,
        "entry_count": entry_count,
        "opening_balance": _fmt_minor(opbd_m, dec),
        "total_credits": _fmt_minor(credits_m, dec),
        "total_debits": _fmt_minor(debits_m, dec),
        "expected_closing_balance": _fmt_minor(clbd_m, dec),
        "computed_closing_balance": _fmt_minor(computed_clbd, dec),
        "reconciled": computed_clbd == clbd_m,
    }
