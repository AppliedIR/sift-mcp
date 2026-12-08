"""setup-sift.sh's Next steps tell a Codex user how to get the introduction.

Only the Next steps block runs; nothing is installed.
"""

from pathlib import Path

import pytest
from installer_rig import cut, run

TEXT = (Path(__file__).resolve().parents[1] / "setup-sift.sh").read_text()
BLOCK = cut(TEXT, 'echo -e "${BOLD}Next steps:${NC}"', "esac\n", keep_end=True)
CODEX_HINT = "  Ask Codex to run the vhir-welcome skill for an introduction."


@pytest.mark.parametrize("client", ["codex", "claude-code", "librechat"])
def test_only_codex_next_steps_name_the_welcome_skill(tmp_path, client):
    head = f"set -euo pipefail\nBOLD=; NC=\nCLIENT={client}\nSHELL_RC=~/.bashrc\n"
    p, _ = run(tmp_path, head + BLOCK)
    lines = p.stdout.splitlines()
    assert p.returncode == 0, p.stderr
    assert "    vhir case init <case-name>" in lines  # the block ran
    assert (CODEX_HINT in lines) == (client == "codex")
