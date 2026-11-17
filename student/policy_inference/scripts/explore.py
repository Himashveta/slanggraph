from pathlib import Path
from langgraph.prebuilt.security import parse_security_manifest

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
CLASSES = (CORPUS / "classes.slp").read_text()


def check(slp_file, tool, cases):
    print("\n" + "=" * 60)
    print(f"{slp_file}  (tool: {tool})")
    print("=" * 60)
    manifest = parse_security_manifest(CLASSES + (CORPUS / slp_file).read_text())
    for args in cases:
        print(f"\ninput: {args}")
        try:
            for line in manifest.expand(tool, args):
                print(f"  GRANT {line.class_name} {line.operation} "
                      f"{line.selector} [{line.requirement.value}]")
        except Exception as exc:
            print(f"  DENIED {exc}")


check("06_share_document.slp", "share_document", [
    {"mode": "view", "path": "/etc/hostname"},
    {"mode": "email", "path": "/etc/hostname", "recipient": "a@example.com"},
    {"mode": "other", "path": "/etc/hostname"},
])

check("07_read_config.slp", "read_config", [
    {"name": "app.ini"},
    {"name": "../../../etc/passwd"},
    {"name": "../../../etc/hostname"},
])
