import base64, json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from nbrain_mena_openbanking import (
    audit_sama_fapi_consent,
    build_pacs008_xml,
    iban_mod97_ok,
    reconcile_camt053_xml,
    validate_instapay_transfer,
    validate_uae_aani_transfer,
)

def make_iban(cc: str, bban: str) -> str:
    num = int("".join(str(ord(c) - 55) if c.isalpha() else c for c in bban + cc + "00"))
    return f"{cc}{98 - num % 97:02d}{bban}"

class TestOpenBanking(unittest.TestCase):
    def test_instapay_and_aani(self):
        self.assertTrue(validate_instapay_transfer("nadeem.badr@instapay", "12500.50")["valid"])
        self.assertFalse(validate_instapay_transfer("nadeem.badr@instapay", "85000.00")["valid"])
        self.assertTrue(validate_uae_aani_transfer("+971501234567", "4500.00")["valid"])
        self.assertFalse(validate_uae_aani_transfer("+971501234567", "60000.00")["valid"])

    def test_sama_fapi_jws(self):
        good_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "PS256", "kid": "sama-tpp-key-1"}).encode()).decode().rstrip("=")
        bad_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": "k1"}).encode()).decode().rstrip("=")
        self.assertTrue(audit_sama_fapi_consent(["ReadAccountsBasic", "ReadBalances"], f"{good_hdr}..sigbytes", "2027-01-01T00:00:00Z")["compliant"])
        self.assertFalse(audit_sama_fapi_consent(["ReadAccountsBasic"], f"{bad_hdr}..sigbytes", "2027-01-01T00:00:00Z")["compliant"])

    def test_pacs008_and_camt053_reconciliation(self):
        sa1 = make_iban("SA", "80000000608010167519")
        sa2 = make_iban("SA", "44200000012345678912")
        self.assertTrue(iban_mod97_ok(sa1))
        xml_pacs = build_pacs008_xml(
            "MSG-RYD-001", "2026-12-06T02:00:00Z", "550e8400-e29b-41d4-a716-446655440000",
            "2026-12-06", "15250.75", "SAR", "NBrain Studio LLC", sa1, "RJHIARIY",
            "Al Amal Hospital", sa2, "NCBKSAJE", "SARIE"
        )
        self.assertIn('<IntrBkSttlmAmt Ccy="SAR">15250.75</IntrBkSttlmAmt>', xml_pacs)

        camt = '''<?xml version="1.0" encoding="UTF-8"?>
        <Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.10">
          <BkToCstmrStmt><Stmt>
            <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="BHD">1000.000</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
            <Ntry><Amt Ccy="BHD">250.500</Amt><CdtDbtInd>CRDT</CdtDbtInd></Ntry>
            <Ntry><Amt Ccy="BHD">100.125</Amt><CdtDbtInd>DBIT</CdtDbtInd></Ntry>
            <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="BHD">1150.375</Amt><CdtDbtInd>CRDT</CdtDbtInd></Bal>
          </Stmt></BkToCstmrStmt>
        </Document>'''
        rec = reconcile_camt053_xml(camt)
        self.assertTrue(rec["reconciled"])
        self.assertEqual(rec["computed_closing_balance"], "1150.375")

        with self.assertRaises(ValueError):
            reconcile_camt053_xml('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document/>')

if __name__ == "__main__":
    unittest.main()
