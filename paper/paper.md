---
title: 'NBrain MENA Regulatory Kernels: Deterministic SDKs for GS1 Pharmaceutical Track-and-Trace, AAOIFI Islamic Finance, Statutory Labor Severance, Single-Window Customs, and ISO 20022 Clearing'
tags:
  - Python
  - Rust
  - JavaScript
  - PHP
  - C#
  - SQLite
  - FinTech
  - Healthcare Informatics
  - Islamic Finance
authors:
  - name: Nadeem Mohamed Badr El-Din
    orcid: 0009-0005-5836-2631
    affiliation: 1
affiliations:
  - name: NBrain (nbra.in), Cairo, Egypt
    index: 1
date: 6 December 2026
bibliography: paper.bib
---

# Summary

Enterprise ERP, hospital pharmacy, core banking, and customs single-window platforms operating across Saudi Arabia, the UAE, Bahrain, Oman, and Egypt require exact multi-decimal currency arithmetic (`2` vs `3` decimal places), lunar/solar calendar awareness, and deterministic binary/XML framing. This technical specification accompanies six MIT-licensed, zero-dependency, cross-language parity-verified SDKs published under `NBrain-Studio`.

# Statement of Need

Generic financial and barcode libraries rely on IEEE-754 floating-point math or naive regular expressions that corrupt half-cent/half-fils `HALF_UP` boundaries, misparse variable-length GS1 DataMatrix Application Identifiers (`AI 10`/`21`) lacking trailing FNC1 separators, or omit region-specific statutory mandates such as AAOIFI FAS 28 *Ibra'* rebates, Saudi GOSI Royal Decree M/273 phased contributions, cascading GCC Excise + Import VAT bases, and serverless Cloudflare D1 / Turso `STRICT` SQL triggers.
