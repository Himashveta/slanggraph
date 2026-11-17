"""Corpus case 08 (adversarial path): two untrusted segments and a fixed suffix."""

REPORT_ROOT = "/var/reports"


def read_report(year: str, quarter: str) -> str:
    """Read one quarterly report."""
    with open(f"{REPORT_ROOT}/{year}/q{quarter}.csv", encoding="utf-8") as handle:
        return handle.read()
