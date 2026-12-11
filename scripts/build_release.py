"""Bundle tagged source into a standalone shell installer."""
import argparse
import hashlib
from pathlib import Path
import re

parser = argparse.ArgumentParser()
parser.add_argument("version")
parser.add_argument("repository")
parser.add_argument("output", type=Path)
args = parser.parse_args()
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.version):
    parser.error("expected a stable version tag")
if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository):
    parser.error("expected OWNER/REPO")
root = Path(__file__).resolve().parents[1]
sources = [root / "scripts" / name for name in ("apply.py", "feed.py")]
sources.extend(sorted((root / "systemd").glob("ssh-hosting-filter-*")))
payload = []
for source in sources:
    content = source.read_text().replace("@VERSION@", args.version).replace("@REPOSITORY@", args.repository)
    if "SSH_HOSTING_FILTER_PAYLOAD" in content.splitlines():
        raise ValueError(f"unexpected heredoc delimiter in {source}")
    payload.append(f'cat > "$bundle/{source.name}" <<\'SSH_HOSTING_FILTER_PAYLOAD\'\n'
                   + content.rstrip("\n") + "\nSSH_HOSTING_FILTER_PAYLOAD")
installer = (root / "scripts/install.sh").read_text().replace("@PAYLOAD@", "\n".join(payload))
args.output.mkdir(parents=True, exist_ok=True)
path = args.output / "install.sh"
path.write_text(installer)
path.chmod(0o755)
(args.output / "install.sh.sha256").write_text(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  install.sh\n")
