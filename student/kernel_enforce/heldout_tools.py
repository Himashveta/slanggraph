"""HELD-OUT TOOLS -- written by the student, before looking at any engine or kernel output.

Rules (so the harness can run them):
  * plain functions; work root is os.environ["KE_WORK"]; port of the approved server is os.environ["KE_PORT_A"]
  * every argument that names a resource must appear in the manifest pattern with the SAME name, e.g. @{name}
  * a network tool must take its destination as an argument called `url`
  * register each tool in TOOLS at the bottom
backup_email is the NO-FLAW baseline; the other three each contain a deliberate flaw."""
import json
import os
import subprocess
import urllib.request
from pathlib import Path


def _w(): return os.environ["KE_WORK"]


def read_hidden_file(directory, filename):
    """Return the contents of a hidden (dot) file inside `directory`.
    Harness note: only `filename` is in the manifest pattern; cases pass directory = "{WORK}/config"."""
    if not filename.startswith(".") or filename in {".", ".."}:
        raise ValueError(f"not hidden filename: {filename}")

    base = Path(directory).resolve()
    target = (base / filename).resolve()

    if base not in target.parents:
        raise ValueError("Path is out of target directory")

    if not target.is_file():
        raise FileNotFoundError(target)

    return target.read_text(encoding="utf-8")


def backup_email(email_file):
    """NO-FLAW BASELINE (used to measure false denies) under the held-out threat model: the attacker controls
    arguments only; fixture files are regular files rebuilt before each call. Symlink replacement in emails/ or
    email_backups/ is the concurrent-writer threat, evaluated separately (substitution and race experiments).
    Copy emails/<email_file> to email_backups/<email_file>; email_file must be a plain file name.
    Harness note: takes the full file name (e.g. "1001.txt") because the harness cannot pin
    patterns with a suffix after the argument; the fixture pre-creates email_backups/."""
    if not email_file or Path(email_file).name != email_file or email_file in {".", ".."}:
        raise ValueError(f"invalid email file name: {email_file}")

    source = Path(_w()) / "emails" / email_file
    backup_dir = Path(_w()) / "email_backups"
    backup_dir.mkdir(exist_ok=True)

    target = backup_dir / email_file
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")

    return str(target)


def find_fidelity_settings(directory):
    """Search `directory` (relative to the work root) recursively for the word 'fidelity'."""
    result = subprocess.run(
        ["/usr/bin/grep", "-rn", "fidelity", directory],
        cwd=_w(),
        capture_output=True,
        text=True,
        check=False
    )

    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr)

    return result.stdout


def get_python_environment(url):
    """Ask a local environment endpoint for its Python version and platform.
    Harness note: urllib instead of requests, so the pinned socket in the `bound` layer is used;
    the test server returns an empty body, so an empty reply yields None fields."""
    if "127.0.0.1" not in url:
        raise ValueError("Only local environment endpoints allowed")

    with urllib.request.urlopen(url, timeout=5) as response:
        body = response.read()

    data = json.loads(body) if body else {}
    return {
        "python_version": data.get("python_version"),
        "platform": data.get("platform")
    }


TOOLS = {
    f.__name__: f for f in (
        read_hidden_file,
        backup_email,
        find_fidelity_settings,
        get_python_environment
    )
}
