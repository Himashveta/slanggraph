import tempfile
from pathlib import Path
from langgraph.prebuilt.security import parse_security_manifest

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
CLASSES = (CORPUS / "classes.slp").read_text()

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    config_dir = root / "config"
    config_dir.mkdir()
    (config_dir / "app.ini").write_text("ok")
    (root / "secret.txt").write_text("outside the intended directory")

    manifest_text = CLASSES + f"""
tool read_config {{
  fs read {config_dir}/@{{name}} need
}}
"""
    manifest = parse_security_manifest(manifest_text)
    print("intended directory:", config_dir)
    for name in ["app.ini", "../secret.txt", "../../etc/hostname", "./app.ini", "sub/../app.ini"]:
        try:
            lines = manifest.expand("read_config", {"name": name})
            for line in lines:
                print(f"{name!r:24} GRANT {line.operation} {line.selector}")
        except Exception as exc:
            print(f"{name!r:24} DENIED {exc}")
