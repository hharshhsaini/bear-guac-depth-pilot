"""Replay the saved npm and Syft inputs against two pinned GUAC commits."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


COMMITS = {
    "main": "b4de1c8020e33d00f0bd9bfb702fc4274ad258f3",
    "pr": "a0fd55fb1c00a5f349f7747069f5097ad2f4bce1",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guac_checkout", type=Path)
    args = parser.parse_args()
    checkout = args.guac_checkout.resolve()
    pilot = Path(__file__).resolve().parent

    with tempfile.TemporaryDirectory(prefix="bear-guac-replay-") as temp:
        for label, commit in COMMITS.items():
            worktree = Path(temp) / label
            subprocess.run(["git", "worktree", "add", "--quiet", "--detach", worktree, commit],
                           cwd=checkout, check=True)
            try:
                output = subprocess.check_output(
                    ["go", "run", pilot / "audit.go", pilot / "inputs"], cwd=worktree, text=True
                )
                sample = {"guac_commit": commit, "samples": json.loads(output)}
                (pilot / f"guac-{label}.json").write_text(json.dumps(sample, indent=2) + "\n")
            finally:
                subprocess.run(["git", "worktree", "remove", worktree], cwd=checkout, check=True)


if __name__ == "__main__":
    main()
