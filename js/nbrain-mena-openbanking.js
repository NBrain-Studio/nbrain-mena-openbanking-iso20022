/*! nbrain-mena-openbanking v1.0.0 | MIT | NBrain (https://nbra.in) & Eng. Nadeem Mohamed Badr El-Din */
"use strict";
const IBAN_LEN = { SA: 24, AE: 23, EG: 29, BH: 22, KW: 30, QA: 29, OM: 23, JO: 30 };
const CCY_DEC = { SAR: 2, AED: 2, EGP: 2, QAR: 2, BHD: 3, KWD: 3, OMR: 3, JOD: 3 };
const SAMA_SCOPES = new Set([
  "ReadAccountsBasic", "ReadAccountsDetail", "ReadBalances",
  "ReadBeneficiariesDetail", "ReadTransactionsBasic", "ReadTransactionsDetail",
  "ManageDomesticPayments", "ManageDomesticScheduledPayments"
]);

function toMinor(amount, dec) {
  const s = String(amount).trim();
  if (!/^\d+(\.\d+)?$/.test(s)) throw new Error("Invalid amount: " + s);
  const p = s.split(".");
  const frac = (p[1] || "") + "0".repeat(dec + 1);
  let ip = BigInt(p[0]);
  let fp = BigInt(frac.slice(0, dec));
  if (Number(frac[dec]) >= 5) {
    fp += 1n;
    const scale = 10n ** BigInt(dec);
    if (fp >= scale) { fp = 0n; ip += 1n; }
  }
  return ip * (10n ** BigInt(dec)) + fp;
}

function fmtMinor(m, dec) {
  const sign = m < 0n ? "-" : "";
  const a = m < 0n ? -m : m;
  const scale = 10n ** BigInt(dec);
  return sign + String(a / scale) + "." + String(a % scale).padStart(dec, "0");
}

function ibanMod97Ok(iban) {
  const s = String(iban).replace(/\s+/g, "").toUpperCase();
  if (s.length < 15 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(s)) return false;
  const cc = s.slice(0, 2);
  if (IBAN_LEN[cc] && s.length !== IBAN_LEN[cc]) return false;
  const rearr = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of rearr) {
    const val = ch >= "A" && ch <= "Z" ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of val) rem = (rem * 10 + Number(d)) % 97;
  }
  return rem === 1;
}

function validateInstapayTransfer(ipaOrIban, amountEgp, capEgp = "70000.00") {
  const target = String(ipaOrIban).trim();
  const amt = toMinor(amountEgp, 2), cap = toMinor(capEgp, 2);
  const errors = [];
  let idType = "IBAN";
  if (target.includes("@")) {
    idType = "IPA";
    if (!/^[a-z0-9._\-]{3,50}@instapay$/.test(target.toLowerCase())) errors.push("INVALID_INSTAPAY_IPA_ALIAS");
  } else if (!(target.toUpperCase().startsWith("EG") && ibanMod97Ok(target))) {
    errors.push("INVALID_EGYPT_IBAN");
  }
  if (amt <= 0n) errors.push("ZERO_AMOUNT");
  if (amt > cap) errors.push("EXCEEDS_CBE_IPN_SINGLE_TX_LIMIT");
  return { rail: "EG_CBE_IPN_INSTAPAY", id_type: idType, amount: fmtMinor(amt, 2), valid: errors.length === 0, errors };
}

function validateUaeAaniTransfer(proxyOrIban, amountAed, capAed = "50000.00") {
  const target = String(proxyOrIban).replace(/\s+/g, "");
  const amt = toMinor(amountAed, 2), cap = toMinor(capAed, 2);
  const errors = [];
  let idType = "IBAN";
  if (target.startsWith("+")) {
    idType = "MOBILE_PROXY";
    if (!/^\+9715\d{8}$/.test(target)) errors.push("INVALID_UAE_MOBILE_PROXY");
  } else if (!(target.toUpperCase().startsWith("AE") && ibanMod97Ok(target))) {
    errors.push("INVALID_UAE_IBAN");
  }
  if (amt <= 0n) errors.push("ZERO_AMOUNT");
  if (amt > cap) errors.push("EXCEEDS_AANI_FAST_PAYMENT_LIMIT");
  return { rail: "AE_CBUAE_AANI", id_type: idType, amount: fmtMinor(amt, 2), valid: errors.length === 0, errors };
}

function auditSamaFapiConsent(permissions, detachedJws, expiresAtIso, nowIso = "2026-12-06T00:00:00Z") {
  const errors = [];
  if (!permissions || permissions.length === 0) errors.push("EMPTY_PERMISSIONS");
  if (permissions && permissions.some((p) => !SAMA_SCOPES.has(p))) errors.push("UNKNOWN_SAMA_PERMISSION");
  if (String(expiresAtIso) <= String(nowIso)) errors.push("CONSENT_EXPIRED");
  const parts = String(detachedJws).split(".");
  if (parts.length !== 3 || parts[1] !== "" || !parts[0] || !parts[2]) {
    errors.push("MALFORMED_DETACHED_JWS");
  } else {
    try {
      const hdr = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
      if (!["PS256", "ES256"].includes(hdr.alg)) errors.push("FAPI_DISALLOWED_JWS_ALG");
      if (!hdr.kid) errors.push("MISSING_JWS_KID");
    } catch (_) {
      errors.push("INVALID_JWS_HEADER_JSON");
    }
  }
  return { framework: "SA_SAMA_OPEN_BANKING_FAPI", compliant: errors.length === 0, errors };
}

module.exports = { ibanMod97Ok, validateInstapayTransfer, validateUaeAaniTransfer, auditSamaFapiConsent };
