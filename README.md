# `nbrain-mena-openbanking-iso20022` — MENA Open Banking & Interbank ISO 20022 Clearing SDK

Engineered by **[Eng. Nadeem Mohamed Badr El-Din](https://nadeembadr.com)** ([ORCID `0009-0005-5836-2631`](https://orcid.org/0009-0005-5836-2631)) — Founder of **[NBrain (`nbra.in`)](https://nbra.in)**.

Zero-dependency Open Banking & Instant Payment Clearing SDK in **Python and JavaScript**:
- **Saudi SAMA Open Banking KSA (`FAPI` + `SARIE`)**: Audits AIS/PIS permission scopes and detached RFC 7515 JWS headers (`PS256`/`ES256`, rejecting symmetric `HS256` and `alg=none`).
- **UAE CBUAE Al Etihad Payments (`Aani`)**: Validates `+9715XXXXXXXX` mobile aliases, 23-character `AE` IBANs, and instant transfer limits.
- **Egypt CBE Instant Payment Network (`InstaPay`)**: Validates `handle@instapay` IPAs, 29-character `EG` IBANs, and statutory per-transaction caps.
- **ISO 20022 `pacs.008.001.10` & `camt.053.001.10`**: Generates UETR-tagged interbank credit transfers (`SAR`, `AED`, `EGP`, `BHD`, `KWD`, `OMR`, `JOD`) and performs XXE-safe minor-unit statement balance reconciliation (`OPBD + CRDT - DBIT == CLBD`).

License: MIT
