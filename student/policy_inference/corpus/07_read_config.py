"""Corpus case 07 (adversarial path): base directory plus untrusted name."""

CONFIG_DIR = "/srv/app/config"


def read_config(name: str) -> str:
    """Read a named file from the config directory."""
    # Deliberately plain concatenation, not os.path.join: join would discard
    # CONFIG_DIR for an absolute `name`, and the manifest pattern would no
    # longer describe the path actually opened.
    with open(f"{CONFIG_DIR}/{name}", encoding="utf-8") as handle:
        return handle.read()
