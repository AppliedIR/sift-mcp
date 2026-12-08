"""Tests for sift_mcp.executor — subprocess execution."""

import os
import signal
import subprocess
import sys
import threading

import pytest
from sift_mcp import executor
from sift_mcp.exceptions import ExecutionError, ExecutionTimeoutError
from sift_mcp.executor import _truncate, execute


class TestExecutor:
    def test_simple_command(self):
        result = execute(["echo", "hello world"])
        assert result["exit_code"] == 0
        assert "hello world" in result["stdout"]
        assert result["elapsed_seconds"] >= 0

    def test_command_with_stderr(self):
        result = execute(["ls", "/nonexistent_path_xyz"])
        assert result["exit_code"] != 0
        assert result["stderr"]

    def test_binary_not_found(self):
        with pytest.raises(ExecutionError, match="Binary not found"):
            execute(["definitely_not_a_binary_xyz"])

    def test_timeout(self):
        with pytest.raises(ExecutionTimeoutError):
            execute(["sleep", "30"], timeout=2)

    @pytest.mark.parametrize("limit", [0.0, -1])
    def test_a_time_limit_that_leaves_no_time_never_starts_the_command(
        self, tmp_path, limit
    ):
        marker = tmp_path / "ran"
        script = tmp_path / "writes.py"
        script.write_text(f"open({str(marker)!r}, 'w').close()\n")
        with pytest.raises(ExecutionError, match="did not start"):
            execute([sys.executable, str(script)], timeout=limit)
        assert not marker.exists()

    def test_command_list_preserved(self):
        result = execute(["echo", "a", "b", "c"])
        assert result["command"] == ["echo", "a", "b", "c"]

    def test_save_output(self, tmp_path, monkeypatch):
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setattr("sift_mcp.executor.resolve_case_dir", lambda: "")
        result = execute(
            ["echo", "saved output"],
            save_output=True,
            save_dir=str(tmp_path),
        )
        assert "output_file" in result
        assert "output_sha256" in result
        from pathlib import Path

        assert Path(result["output_file"]).exists()

    def test_cwd(self, tmp_path):
        result = execute(["pwd"], cwd=str(tmp_path))
        assert str(tmp_path) in result["stdout"]

    def test_oserror_catch(self, tmp_path):
        """OSError subclass (e.g., bad exec format) should be caught."""
        # Create a file with no exec permission to trigger OSError
        bad_binary = tmp_path / "badbin"
        bad_binary.write_text("not a binary")
        bad_binary.chmod(0o755)
        with pytest.raises(ExecutionError, match="OS error executing"):
            execute([str(bad_binary)])


class TestAutoSave:
    """Tests for threshold-based auto-save behavior."""

    def test_auto_save_when_exceeds_budget(self, tmp_path, monkeypatch):
        """Output > budget with case dir set → file saved automatically."""
        (tmp_path / "CASE.yaml").write_text("case_id: test\n")  # a case, not a bare dir
        monkeypatch.setenv("VHIR_CASE_DIR", str(tmp_path))
        monkeypatch.setenv("SIFT_RESPONSE_BUDGET", "100")  # tiny budget
        extractions = tmp_path / "extractions"
        extractions.mkdir()
        # Generate output exceeding the budget
        result = execute(["python3", "-c", "print('x' * 500)"])
        assert "output_file" in result
        assert "output_sha256" in result
        from pathlib import Path

        assert Path(result["output_file"]).exists()

    def test_saved_in_a_case_when_under_budget(self, tmp_path, monkeypatch):
        """Output < budget in a case → still saved: a finding may cite it."""
        (tmp_path / "CASE.yaml").write_text("case_id: test\n")
        monkeypatch.setenv("VHIR_CASE_DIR", str(tmp_path))
        result = execute(["echo", "small"])
        assert result["output_file"].startswith(str(tmp_path / "extractions"))

    def test_no_save_without_case_dir(self, monkeypatch):
        """Output > budget but no VHIR_CASE_DIR → no file saved."""
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setattr("sift_mcp.executor.resolve_case_dir", lambda: "")
        monkeypatch.setenv("SIFT_RESPONSE_BUDGET", "10")
        result = execute(["python3", "-c", "print('x' * 500)"])
        assert "output_file" not in result

    def test_explicit_save_output_still_works(self, tmp_path, monkeypatch):
        """save_output=True always saves regardless of budget."""
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setattr("sift_mcp.executor.resolve_case_dir", lambda: "")
        result = execute(["echo", "small"], save_output=True, save_dir=str(tmp_path))
        assert "output_file" in result

    def test_stdout_not_truncated(self, monkeypatch):
        """Raw stdout is preserved (no more _truncate on stdout)."""
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        # Generate output that would have been truncated at old 50KB limit
        result = execute(["python3", "-c", "print('a' * 200)"])
        assert "... [truncated" not in result["stdout"]
        assert result["stdout_total_bytes"] > 0

    def test_stderr_still_truncated(self, monkeypatch):
        """Stderr truncation is unchanged."""
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        # stderr with enough content to test truncation threshold
        result = execute(
            ["python3", "-c", "import sys; sys.stderr.write('e' * 100000)"]
        )
        # With 50MB max, stderr limit is 50MB/10 = 5MB — won't actually truncate 100KB
        # But the mechanism exists; just verify stderr is captured
        assert result["stderr"]


class TestSaveOutputBlockedPrefixes:
    """Tests for blocked-prefix enforcement in _save_output."""

    def test_save_to_etc_blocked(self):
        """Saving to /etc/ should be blocked."""
        with pytest.raises(ExecutionError, match="system directory"):
            execute(["echo", "test"], save_output=True, save_dir="/etc/evil")

    def test_save_to_etc_backup_allowed(self, tmp_path, monkeypatch):
        """Saving to /etc-backup/ should NOT be blocked (partial match)."""
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setattr("sift_mcp.executor.resolve_case_dir", lambda: "")
        etc_backup = tmp_path / "etc-backup"
        etc_backup.mkdir()
        result = execute(["echo", "test"], save_output=True, save_dir=str(etc_backup))
        assert result["exit_code"] == 0

    def test_save_to_usr_local_blocked(self):
        """Saving to /usr/local/ should be blocked."""
        with pytest.raises(ExecutionError, match="system directory"):
            execute(["echo", "test"], save_output=True, save_dir="/usr/local/out")

    def test_save_to_case_dir_allowed(self, tmp_path, monkeypatch):
        """Saving within VHIR_CASE_DIR should be allowed."""
        (tmp_path / "CASE.yaml").write_text("case_id: test\n")
        monkeypatch.setenv("VHIR_CASE_DIR", str(tmp_path))
        out = tmp_path / "extractions"
        out.mkdir()
        result = execute(["echo", "test"], save_output=True, save_dir=str(out))
        assert result["exit_code"] == 0

    def test_save_outside_case_dir_blocked(self, tmp_path, monkeypatch):
        """When VHIR_CASE_DIR is set, saving outside it should fail."""
        case_dir = tmp_path / "case"
        case_dir.mkdir()
        (case_dir / "CASE.yaml").write_text("case_id: test\n")  # a case, not a bare dir
        monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
        other = tmp_path / "other"
        other.mkdir()
        with pytest.raises(ExecutionError, match="outside the case directory"):
            execute(["echo", "test"], save_output=True, save_dir=str(other))


class TestByteLimit:
    """Tests for incremental pipe reading with byte limit enforcement."""

    @pytest.fixture(autouse=True)
    def _no_case(self, monkeypatch):
        """No case, whatever pointer HOME holds (in one, stdout is kept whole)."""
        monkeypatch.setattr("sift_mcp.executor.resolve_case_dir", lambda: "")

    def test_normal_output_unaffected(self, monkeypatch):
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        result = execute(["echo", "hello"])
        assert "hello" in result["stdout"]
        assert result.get("truncated") is not True

    def test_output_truncated_at_limit(self, monkeypatch):
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setenv("SIFT_MAX_OUTPUT", "1000")
        result = execute(
            ["python3", "-c", "import sys; sys.stdout.buffer.write(b'x' * 5000)"]
        )
        assert result["truncated"] is True
        assert result["stdout_total_bytes"] <= 1000

    def test_process_killed_on_limit(self, monkeypatch):
        """Process producing infinite output should be killed, not OOM."""
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setenv("SIFT_MAX_OUTPUT", "2000")
        result = execute(
            [
                "python3",
                "-c",
                "import sys;\nwhile True: sys.stdout.buffer.write(b'A' * 1024)",
            ]
        )
        assert result["truncated"] is True
        assert result["stdout_total_bytes"] <= 2000

    @pytest.mark.parametrize(
        "end,exit_code",
        [
            ("sys.exit(7)", 7),
            ("sys.stdout.flush(); os.kill(os.getpid(), signal.SIGTERM)", -15),
        ],
        ids=["exit", "own-sigterm"],
    )
    def test_a_run_that_exited_as_its_output_reached_the_limit_is_not_stopped(
        self, monkeypatch, end, exit_code
    ):
        """The child exits on its own before the loop sees the limit.

        The pipe readers wait until the first timed wait, which then waits for
        the child to exit (without reaping it) and for both readers to finish,
        and reports the run as still going. The loop's next pass finds the
        limit reached with a child that has already exited by itself.
        """
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setenv("SIFT_MAX_OUTPUT", "20000")
        go, done = threading.Event(), threading.Semaphore(0)
        read_pipe = executor._read_pipe

        def gated(*a):
            go.wait(10)
            try:
                read_pipe(*a)
            finally:
                done.release()

        class FirstWaitAfterExit(subprocess.Popen):
            first = True

            def wait(self, timeout=None):
                if FirstWaitAfterExit.first and timeout is not None:
                    FirstWaitAfterExit.first = False
                    go.set()
                    os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOWAIT)
                    done.acquire(timeout=10)
                    done.acquire(timeout=10)
                    raise subprocess.TimeoutExpired(self.args, timeout)
                return super().wait(timeout)

        monkeypatch.setattr(executor, "_read_pipe", gated)
        monkeypatch.setattr(executor.subprocess, "Popen", FirstWaitAfterExit)
        code = f"import os, signal, sys; sys.stdout.write('x' * 20100); {end}"
        result = execute([sys.executable, "-c", code], timeout=30)
        assert "stopped" not in result
        assert result["exit_code"] == exit_code
        assert result["truncated"] is True

    def test_timeout_still_works(self, monkeypatch):
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        with pytest.raises(ExecutionTimeoutError):
            execute(["sleep", "30"], timeout=2)


GROUP_KILL = (
    "a process in the gateway's memory group was killed {} while sh ran; "
    "the gateway kept running. journalctl --user -u vhir-gateway names the process"
)
LIMIT_KILL = GROUP_KILL.format("at the gateway's memory limit (3221225472 bytes)")
SYSTEM_KILL = GROUP_KILL.format("when the system ran out of memory")
OUTSIDE_KILL = (
    "sh was killed by SIGKILL from outside sift-mcp, not at a memory limit; "
    "journalctl --user -u vhir-gateway may name the sender"
)
UNCOUNTED_KILL = OUTSIDE_KILL.replace(", not at a memory limit", "")


class TestKillCause:
    """A run that ended without a stop sift-mcp sent, and failed, says why when
    a kill explains it: the cgroup's oom_kill count rose, or SIGKILL."""

    @pytest.fixture
    def cg(self, tmp_path, monkeypatch):
        """A cgroup v2 tree of its own: the gateway's group /g, no kills yet."""
        monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
        monkeypatch.setattr(executor, "resolve_case_dir", lambda: "")
        (tmp_path / "cgroup").write_text("1:name=systemd:/x\n0::/g\n")
        g = tmp_path / "fs" / "g"
        g.mkdir(parents=True)
        (g / "memory.events").write_text("low 0\nhigh 0\nmax 4\noom 1\noom_kill 0\n")
        (g / "memory.max").write_text("3221225472\n")
        monkeypatch.setattr(executor, "_CGROUP", str(tmp_path / "cgroup"))
        monkeypatch.setattr(executor, "_CGROUP_FS", str(tmp_path / "fs"))
        return g

    def _run(self, g, end, kills=1, own=True, **kw):
        """The command counts `kills` as the kernel would, each at the group's
        own limit unless not `own`, then ends as `end`."""
        events = f"oom {1 + kills * own}\\noom_kill {kills}\\n"
        bump = f"printf '{events}' > {g}/memory.events; {end}"
        return execute(["sh", "-c", bump], **kw)

    @pytest.mark.parametrize("end", ["kill -9 $$", "exit 1"], ids=["leader", "child"])
    def test_a_kill_at_the_limit_names_the_limit(self, cg, end):
        assert self._run(cg, end)["kill_cause"] == LIMIT_KILL

    def test_a_kill_with_no_limit_of_its_own_names_the_system(self, cg):
        (cg / "memory.max").write_text("max\n")
        assert self._run(cg, "exit 1")["kill_cause"] == SYSTEM_KILL

    def test_a_system_kill_in_a_capped_group_names_the_system(self, cg):
        r = self._run(cg, "exit 1", own=False)  # oom_kill rose, oom didn't
        assert r["kill_cause"] == SYSTEM_KILL

    def test_a_sigkill_with_no_count_rise_is_named_as_from_outside(self, cg):
        r = self._run(cg, "kill -9 $$", kills=0)
        assert (r["exit_code"], r["kill_cause"]) == (-signal.SIGKILL, OUTSIDE_KILL)

    @pytest.mark.parametrize(
        "cgroup",
        ["missing", "1:name=systemd:/x\n", "0::/\n"],
        ids=["none", "v1", "root"],
    )
    def test_an_unreadable_count_names_only_sigkill(self, cg, cgroup, monkeypatch):
        if cgroup == "missing":
            monkeypatch.setattr(executor, "_CGROUP", str(cg / "missing"))
        else:
            (cg.parent.parent / "cgroup").write_text(cgroup)
        assert "kill_cause" not in self._run(cg, "exit 1")
        assert self._run(cg, "kill -9 $$")["kill_cause"] == UNCOUNTED_KILL

    def test_a_run_that_succeeded_names_no_kill(self, cg):
        assert "kill_cause" not in self._run(cg, "exit 0")

    def test_the_output_limit_stop_keeps_its_own_text(self, cg, monkeypatch):
        monkeypatch.setenv("SIFT_MAX_OUTPUT", "2000")
        r = self._run(cg, "yes")
        assert r["truncated"] is True and r["exit_code"] == -signal.SIGKILL
        assert "kill_cause" not in r

    def test_a_limit_stop_on_an_ended_command_names_no_kill(self, cg, monkeypatch):
        """The kill at the output limit reached a command that had ended: it
        keeps its own exit code and is not "stopped", yet sift-mcp sent a stop,
        so no kill cause is claimed. (A no-op kill stands in for the race.)"""
        monkeypatch.setenv("SIFT_MAX_OUTPUT", "2000")
        monkeypatch.setattr(subprocess.Popen, "kill", lambda self: None)
        r = self._run(cg, "head -c 3000 /dev/zero; sleep 0.5; exit 1")
        assert (r["truncated"], r["exit_code"], "stopped" in r) == (True, 1, False)
        assert "kill_cause" not in r


class TestTruncateNaming:
    """Verify _truncate uses max_chars (not max_bytes)."""

    def test_under_limit(self):
        assert _truncate("hello", 10) == "hello"

    def test_over_limit(self):
        result = _truncate("hello world", 5)
        assert result.startswith("hello")
        assert "truncated at 5 chars" in result
