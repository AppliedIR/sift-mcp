"""check_file: Sysnative, the accessibility binaries, and WinSxS component folders.

- check_file reads a Sysnative path as the System32 path, and says so; a
  baseline match read that way is at most medium confidence.
  check_service, check_process_tree and the baseline build read it as given.
- narrator, utilman, osk, magnify and displayswitch outside their folders are
  masquerade indicators, as sethc and atbroker are (ATT&CK T1546.008).
- Only a path in the baseline reads EXPECTED, a protected name's too.
- A file in a WinSxS component folder that isn't a baseline path reads UNKNOWN
  low, for any file name, when the whole folder name parses, the baseline holds
  its identity (all but version and hash) for that file name, and its version
  is one the baseline lacks for it: the version and the folder hash can't be
  checked. A version the baseline has with a hash it hasn't, and anything else
  in or near WinSxS, stays as it was: SUSPICIOUS for a masquerade target.
- With os_version given, only that build's rows count, when it names a build
  in the baseline: a file only another build holds is not EXPECTED. A
  spelling that names no build in the baseline filters nothing: a match is
  medium, and its reason gives how many baseline builds matched and the
  newest of them (at most three names), in a line of bounded length.

Every row goes through the MCP call_tool handler, on small DBs built with the
package's own writers and importer, with the shipped process_expectations.yaml.
"""

from __future__ import annotations

import pytest
from windows_triage.analysis.paths import normalize_path
from windows_triage.config import Config
from windows_triage.db import ContextDB, KnownGoodDB, known_good
from windows_triage.importers.process_expectations import import_process_expectations
from windows_triage.server import SHORT_NAME_REASON, WindowsTriageServer

from .test_process_tree_checks import CF, PT, YAML, answer

W10 = "W10_22H2_Pro_20230101_19045.0000"  # a 64-bit build
W10X86 = "W10X86_22H2_Pro_20230101_19045.0000"  # a 32-bit build

SXS = "C:\\Windows\\WinSxS\\"
KEY = "31bf3856ad364e35"
VERSION = "10.0.19041.1"
FAKE_VERSION, FAKE_HASH = "10.0.99999.1", "0123456789abcdef"


def comp(arch: str, name: str, version: str, folder_hash: str) -> str:
    return f"{arch}_microsoft-windows-{name}_{KEY}_{version}_none_{folder_hash}"


# file name -> its component name and the baseline folder hash of that component
COMPONENTS = {
    "cmd.exe": ("commandprompt", "1111111111111111"),
    "svchost.exe": ("services-svchost", "2222222222222222"),
    "narrator.exe": ("narrator", "3333333333333333"),
    "utilman.exe": ("utilman", "4444444444444444"),
    "osk.exe": ("osk", "5555555555555555"),
    "magnify.exe": ("magnify", "6666666666666666"),
    "displayswitch.exe": ("displayswitch", "7777777777777777"),
    "sethc.exe": ("sethc", "8888888888888888"),
    "certutil.exe": ("certutil", "9999999999999999"),
    "lsass.exe": ("lsa", "aaaaaaaaaaaaaaaa"),
}
ACCESS = ["narrator.exe", "utilman.exe", "osk.exe", "magnify.exe", "displayswitch.exe"]


def baseline_sxs(name: str, arch: str = "amd64") -> str:
    """The baseline WinSxS path of a file."""
    component, folder_hash = COMPONENTS[name]
    return f"{SXS}{comp(arch, component, VERSION, folder_hash)}\\{name}"


def own_sxs(
    name: str,
    version: str = FAKE_VERSION,
    folder_hash: str = FAKE_HASH,
    arch: str = "amd64",
    component_of: str | None = None,
) -> str:
    """A WinSxS path in a folder named after a baseline component (by default the
    file's own)."""
    component = COMPONENTS[component_of or name][0]
    return f"{SXS}{comp(arch, component, version, folder_hash)}\\{name}"


W10_FILES = [
    *(f"C:\\Windows\\System32\\{n}" for n in [*COMPONENTS, "notepad.exe"]),
    r"C:\Windows\SysWOW64\cmd.exe",
    r"C:\Windows\SysWOW64\svchost.exe",
    *(baseline_sxs(n) for n in COMPONENTS),
]
# NTVDM ships with 32-bit Windows only: the baseline holds it on the 32-bit build alone
NTVDM = [
    r"C:\Windows\System32\ntvdm.exe",
    f"{SXS}{comp('x86', 'ntvdm', VERSION, 'bbbbbbbbbbbbbbbb')}\\ntvdm.exe",
]
# The 32-bit build holds cmd.exe and sethc.exe in x86 components; the 64-bit build doesn't
W10X86_FILES = [
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\System32\sethc.exe",
    baseline_sxs("cmd.exe", arch="x86"),
    baseline_sxs("sethc.exe", arch="x86"),
    *NTVDM,
]
BUILDS = [(W10, W10_FILES, "x64"), (W10X86, W10X86_FILES, "x86")]
# A baseline service whose executable is svchost.exe
SVCHOST_SERVICE = r"%SystemRoot%\{d}\svchost.exe -k NetworkService"


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    root = tmp_path_factory.mktemp("triage-sysnative-winsxs")
    kg = KnownGoodDB(root / "known_good.db", read_only=False)
    kg.init_schema()
    for os_name, files, arch in BUILDS:
        kg.add_os_version(
            os_name, "Windows 10", "Pro", "22H2", "19045", arch, "FileHashes.csv"
        )
        rows = [
            {"path": p, "md5": None, "sha1": None, "sha256": "aa" * 32, "file_size": 1}
            for p in files
        ]
        kg.upsert_files_batch(rows, os_name, "FileHashes.csv")
    kg.upsert_service("Dnscache", W10, binary_path=SVCHOST_SERVICE.format(d="system32"))
    kg.connect().commit()
    kg.close()
    ctx = ContextDB(root / "context.db", read_only=False)
    ctx.init_schema()
    ctx.add_lolbin("certutil.exe", name="Certutil", functions=["Download", "Encode"])
    ctx.close()
    import_process_expectations(db_path=root / "context.db", yaml_path=YAML)
    config = Config(data_dir=root, known_good_db=root / "known_good.db",
                    context_db=root / "context.db", registry_db=root / "absent_registry.db",
                    skip_db_validation=False, cache_size=0)  # fmt: skip
    return WindowsTriageServer(config=config)


def got(srv, path: str, **args) -> dict:
    return answer(srv, CF, {"path": path, **args})


EXPECTED = {"EXPECTED", "EXPECTED_LOLBIN"}
UNVERIFIED = (
    "component folder not in baseline; version and hash unverifiable;"
    " compare the file's signature"
)
NOT_COMPARED = "Hash not compared: the baseline has no SHA256 for this path"
UNKNOWN_COMPONENT = dict(
    verdict="UNKNOWN", confidence="low", path_in_baseline=False, finding_types=[]
)


# --- the accessibility binaries are masquerade targets -----------------------


@pytest.mark.parametrize("name", ACCESS)
def test_red_accessibility_binary_outside_system32_is_suspicious(srv, name):
    r = got(srv, f"C:\\Users\\Public\\{name}")
    assert r["verdict"] == "SUSPICIOUS", r


@pytest.mark.parametrize("name", ["sethc.exe", "cmd.exe"])
def test_ctl_existing_targets_suspicious(srv, name):
    assert got(srv, f"C:\\Users\\Public\\{name}")["verdict"] == "SUSPICIOUS"


@pytest.mark.parametrize("name", ACCESS)
def test_ctl_accessibility_binary_in_system32_expected(srv, name):
    assert got(srv, f"C:\\Windows\\System32\\{name}")["verdict"] in EXPECTED


def test_ctl_baseline_non_target_stays_unknown(srv):
    assert got(srv, r"C:\Users\Public\notepad.exe")["verdict"] == "UNKNOWN"


# --- Sysnative is System32 ---------------------------------------------------


@pytest.mark.parametrize("name", ["cmd.exe", "narrator.exe", "svchost.exe"])
def test_red_sysnative_reads_as_system32(srv, name):
    want = got(srv, f"C:\\Windows\\System32\\{name}")
    r = got(srv, f"C:\\Windows\\Sysnative\\{name}")
    pair = (r["verdict"], r["finding_types"])
    assert pair == (want["verdict"], want["finding_types"]), r


def test_red_sysnative_protected_name_is_in_its_valid_path(srv):
    # cmd.exe is a protected name: its valid_paths are read on the normalised path
    r = got(srv, r"C:\Windows\Sysnative\cmd.exe")
    assert "protected_process_wrong_path" not in r["finding_types"], r


SYSNATIVE_SAID = (
    "Sysnative is a WOW64 path alias, read as System32; a folder of that"
    " name on a disk image isn't Windows's own"
)


def test_red_sysnative_says_it_is_an_alias(srv):
    assert SYSNATIVE_SAID in got(srv, r"C:\Windows\Sysnative\cmd.exe")["reasons"]


def test_ctl_system32_says_nothing_of_sysnative(srv):
    assert SYSNATIVE_SAID not in got(srv, r"C:\Windows\System32\cmd.exe")["reasons"]


@pytest.mark.parametrize("name", ["cmd.exe", "narrator.exe", "svchost.exe"])
def test_red_a_sysnative_baseline_match_is_at_most_medium(srv, name):
    r = got(srv, f"C:\\Windows\\Sysnative\\{name}")
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "medium"), r
    assert SYSNATIVE_SAID in r["reasons"], r


def test_red_a_sysnative_match_with_a_baseline_hash_is_at_most_medium(srv):
    r = got(srv, r"C:\Windows\Sysnative\cmd.exe", hash="aa" * 32)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "medium"), r


@pytest.mark.parametrize("name", ["cmd.exe", "narrator.exe", "svchost.exe"])
def test_ctl_a_system32_baseline_match_stays_high(srv, name):
    r = got(srv, f"C:\\Windows\\System32\\{name}")
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "high"), r


# csrss.exe and powershell.exe are in no build: their valid_paths alone judge them


@pytest.mark.parametrize("d", ["Sysnative", "System32"])
def test_red_protected_name_in_no_build_is_judged_on_the_normalised_path(srv, d):
    r = got(srv, f"C:\\Windows\\{d}\\csrss.exe")
    assert r["path_in_baseline"] is False, r
    assert "protected_process_wrong_path" not in r["finding_types"], r


def test_ctl_protected_name_in_no_build_outside_its_valid_path_is_found(srv):
    r = got(srv, r"C:\Windows\Temp\csrss.exe")
    assert "protected_process_wrong_path" in r["finding_types"], r


@pytest.mark.parametrize("d", ["Sysnative", "System32"])
def test_red_a_short_folder_under_sysnative_could_be_a_valid_path(srv, d):
    # WINDOW~1 can stand for windowspowershell, in powershell.exe's valid_paths
    r = got(srv, f"C:\\Windows\\{d}\\WINDOW~1\\v1.0\\powershell.exe")
    assert r["path_in_baseline"] is False, r
    assert SHORT_NAME_REASON in r["reasons"], r
    assert (r["verdict"], r["confidence"]) == ("SUSPICIOUS", "medium"), r  # capped


def test_guard_sysnative_before_a_final_newline_is_not_rewritten():
    # `$` would also match before a final newline; only the end of the path counts
    got = normalize_path("C:\\Windows\\Sysnative\n", sysnative=True)
    assert got == "\\windows\\sysnative\n"


# --- outside check_file, Sysnative is a real folder ---------------------------
# A service ImagePath (read by the 64-bit service manager) and a process image
# path (from the kernel) never name System32 as Sysnative, an alias only a
# 32-bit process sees: there it names a real folder and is judged as given.


@pytest.mark.parametrize("d", ["Sysnative", "SYSNATIVE"])
def test_red_svchost_under_sysnative_via_check_service_stays_suspicious(srv, d):
    args = {"service_name": "Dnscache", "binary_path": SVCHOST_SERVICE.format(d=d)}
    r = answer(srv, "check_service", args)
    assert r["verdict"] == "SUSPICIOUS", r
    assert not any("Sysnative" in reason for reason in r["reasons"] or []), r


def test_ctl_svchost_under_system32_via_check_service_is_expected(srv):
    path = SVCHOST_SERVICE.format(d="System32")
    args = {"service_name": "Dnscache", "binary_path": path}
    assert answer(srv, "check_service", args)["verdict"] == "EXPECTED"


# An NT-prefixed and a quoted ImagePath reach the same normaliser
SERVICE_FORMS = {
    "nt-prefix": r"\??\C:\Windows\{d}\svchost.exe -k NetworkService",
    "quoted": r'"C:\Windows\{d}\svchost.exe" -k NetworkService',
}


@pytest.mark.parametrize("form", list(SERVICE_FORMS.values()), ids=list(SERVICE_FORMS))
def test_red_prefixed_or_quoted_sysnative_service_path_stays_suspicious(srv, form):
    args = {"service_name": "Dnscache", "binary_path": form.format(d="Sysnative")}
    assert answer(srv, "check_service", args)["verdict"] == "SUSPICIOUS"


@pytest.mark.parametrize("form", list(SERVICE_FORMS.values()), ids=list(SERVICE_FORMS))
def test_ctl_prefixed_or_quoted_system32_service_path_is_expected(srv, form):
    args = {"service_name": "Dnscache", "binary_path": form.format(d="System32")}
    assert answer(srv, "check_service", args)["verdict"] == "EXPECTED"


DEVICE = "\\Device\\HarddiskVolume3\\Windows\\{d}\\{f}"


def test_red_device_qualified_sysnative_lsass_is_not_at_its_path(srv):
    path = DEVICE.format(d="Sysnative", f="lsass.exe")
    args = dict(process_name="lsass.exe", parent_name="wininit.exe", path=path)
    assert "unexpected_path" in answer(srv, PT, args)["finding_types"]


def test_red_device_qualified_sysnative_parent_is_not_at_its_path(srv):
    parent = DEVICE.format(d="Sysnative", f="wininit.exe")
    r = answer(srv, PT, dict(process_name="lsass.exe", parent_name=parent))
    assert "unexpected_parent_path" in r["finding_types"], r


def test_ctl_device_qualified_system32_lsass_and_parent_are_at_their_paths(srv):
    args = dict(process_name="lsass.exe", path=DEVICE.format(d="System32", f="lsass.exe"),
                parent_name=DEVICE.format(d="System32", f="wininit.exe"))  # fmt: skip
    path_findings = {"unexpected_path", "unexpected_parent_path"}
    r = answer(srv, PT, args)
    assert not path_findings & set(r["finding_types"]), r


def test_red_the_baseline_build_keeps_a_sysnative_path_literal():
    # The DB build (upsert_file, upsert_files_batch) stores what these give: a
    # Sysnative row in a source CSV is a real folder, never filed as System32
    path = r"C:\Windows\Sysnative\cmd.exe"
    assert known_good.normalize_path(path) == "\\windows\\sysnative\\cmd.exe"
    assert known_good.extract_directory(path) == "\\windows\\sysnative"


def _store_one_by_one(kg, paths):
    for p in paths:
        kg.upsert_file(p, W10, "FileHashes.csv")


def _store_in_a_batch(kg, paths):
    rows = [{"path": p, "sha256": None, "file_size": 1} for p in paths]
    kg.upsert_files_batch(rows, W10, "FileHashes.csv")


WRITERS = {"upsert-file": _store_one_by_one, "upsert-files-batch": _store_in_a_batch}


@pytest.mark.parametrize("store", list(WRITERS.values()), ids=list(WRITERS))
def test_red_a_writer_stores_a_sysnative_path_beside_system32(tmp_path, store):
    kg = KnownGoodDB(tmp_path / "known_good.db", read_only=False)
    kg.init_schema()
    kg.add_os_version(
        W10, "Windows 10", "Pro", "22H2", "19045", "x64", "FileHashes.csv"
    )
    store(kg, [r"C:\Windows\System32\cmd.exe", r"C:\Windows\Sysnative\cmd.exe"])
    stored = kg.connect().execute(
        "SELECT path_normalized, directory_normalized FROM baseline_files"
        " ORDER BY path_normalized"
    )
    rows = [tuple(row) for row in stored]
    kg.close()
    assert rows == [
        ("\\windows\\sysnative\\cmd.exe", "\\windows\\sysnative"),
        ("\\windows\\system32\\cmd.exe", "\\windows\\system32"),
    ]


# --- a protected name at its baseline WinSxS path -----------------------------


def test_red_protected_name_at_its_baseline_winsxs_path_is_expected(srv):
    r = got(srv, baseline_sxs("svchost.exe"))
    seen = (r["verdict"], r["path_in_baseline"], r["finding_types"])
    assert seen == ("EXPECTED", True, []), r


# --- own component folder, a version the baseline lacks: UNKNOWN low ---------


@pytest.mark.parametrize("name", ["cmd.exe", "svchost.exe"])
def test_red_own_winsxs_component_not_suspicious(srv, name):
    r = got(srv, own_sxs(name))
    assert {k: r[k] for k in UNKNOWN_COMPONENT} == UNKNOWN_COMPONENT, r
    assert UNVERIFIED in r["reasons"], r


@pytest.mark.parametrize("name", [*ACCESS, "sethc.exe", "certutil.exe"])
def test_red_own_component_fake_version_is_unknown_never_expected(srv, name):
    r = got(srv, own_sxs(name))
    assert (r["verdict"], r["confidence"]) == ("UNKNOWN", "low"), r
    assert UNVERIFIED in r["reasons"], r


def test_red_hash_given_in_a_fake_folder_is_not_compared(srv):
    r = got(srv, own_sxs("svchost.exe"), hash="bb" * 32)
    assert (r["verdict"], r["confidence"]) == ("UNKNOWN", "low"), r
    assert NOT_COMPARED in r["reasons"], r


def test_red_x86_baseline_path_on_a_64_bit_build_is_not_expected(srv):
    # the folder is only the 32-bit build's: os_version filters the known directories too
    r = got(srv, baseline_sxs("sethc.exe", arch="x86"), os_version=W10)
    assert r["verdict"] not in EXPECTED, r


def test_ctl_x86_baseline_path_without_os_version_is_expected(srv):
    assert got(srv, baseline_sxs("sethc.exe", arch="x86"))["verdict"] in EXPECTED


@pytest.mark.parametrize("path", NTVDM, ids=["system32", "winsxs"])
def test_red_a_file_only_another_build_holds_is_not_expected(srv, path):
    # os_version names a build in the baseline, and that build lacks the file
    r = got(srv, path, os_version=W10)
    assert r["verdict"] not in EXPECTED, r


@pytest.mark.parametrize("path", NTVDM, ids=["system32", "winsxs"])
def test_ctl_a_file_the_named_build_holds_is_expected(srv, path):
    r = got(srv, path, os_version=W10X86)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "high"), r


# --- os_version: a spelling that names no build of the file filters nothing ----

HOST_SPELLING = "Windows 10"  # as a host names its OS: no baseline tag contains it
HOST_BUILD_SAID = "In a known directory on "
HOST_BUILD_TAIL = (
    "; the os_version given names no baseline build, so the host's build isn't compared"
)


def host_build_line(r: dict) -> str | None:
    """The reason line that names the baseline builds a match came from."""
    lines = [x for x in r["reasons"] if x.startswith(HOST_BUILD_SAID)]
    assert len(lines) <= 1, r
    return lines[0] if lines else None


def test_red_host_spelling_keeps_system32_svchost_in_a_known_directory(srv):
    r = got(srv, r"C:\Windows\System32\svchost.exe", os_version=HOST_SPELLING)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "medium"), r


def test_red_host_spelling_own_component_fake_version_is_unknown(srv):
    r = got(srv, own_sxs("cmd.exe"), os_version=HOST_SPELLING)
    assert (r["verdict"], r["confidence"]) == ("UNKNOWN", "low"), r
    assert UNVERIFIED in r["reasons"], r


def test_limit_host_spelling_x86_baseline_path_reads_as_before(srv):
    # a spelling no tag contains filters nothing: the 32-bit build's folder
    # reads EXPECTED, as it did before os_version filtered directories
    r = got(srv, baseline_sxs("sethc.exe", arch="x86"), os_version=HOST_SPELLING)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "medium"), r


HOST_BUILD_ROWS = {
    "winsxs-x86": (baseline_sxs("sethc.exe", arch="x86"), f"1 baseline build, newest first: {W10X86}"),
    "system32-one-build": (r"C:\Windows\System32\svchost.exe", f"1 baseline build, newest first: {W10}"),
    # the same build number: the later name first
    "system32-two-builds": (r"C:\Windows\System32\cmd.exe", f"2 baseline builds, newest first: {W10}, {W10X86}"),
}  # fmt: skip


@pytest.mark.parametrize(
    "path, said", list(HOST_BUILD_ROWS.values()), ids=list(HOST_BUILD_ROWS)
)
def test_red_host_spelling_names_the_baseline_build_that_matched(srv, path, said):
    r = got(srv, path, os_version=HOST_SPELLING)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "medium"), r
    assert host_build_line(r) == HOST_BUILD_SAID + said + HOST_BUILD_TAIL, r


@pytest.mark.parametrize("args", [{}, {"os_version": W10X86}], ids=["none", "a-build"])
def test_ctl_no_host_build_line_without_a_host_spelling(srv, args):
    r = got(srv, baseline_sxs("sethc.exe", arch="x86"), **args)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "high"), r
    assert host_build_line(r) is None, r


# A protected name at its exact baseline WinSxS path is in the baseline under any
# spelling: read the path as the known directories are read


@pytest.mark.parametrize("name", ["svchost.exe", "lsass.exe"])
@pytest.mark.parametrize("args", [{}, {"hash": "aa" * 32}], ids=["no-hash", "hash"])
def test_red_host_spelling_protected_name_at_its_baseline_path(srv, name, args):
    r = got(srv, baseline_sxs(name), os_version=HOST_SPELLING, **args)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "medium"), r
    assert r["path_in_baseline"] is True, r
    assert "protected_process_wrong_path" not in r["finding_types"], r
    said = f"1 baseline build, newest first: {W10}"
    assert host_build_line(r) == HOST_BUILD_SAID + said + HOST_BUILD_TAIL, r


HOST_SPELLING_ELSEWHERE = {
    "temp": r"C:\Windows\Temp\svchost.exe",
    "forged-hash": own_sxs("svchost.exe", folder_hash="fedcba9876543210", version=VERSION),
    "lsass-in-svchost-component": own_sxs("lsass.exe", component_of="svchost.exe"),
}  # fmt: skip


@pytest.mark.parametrize(
    "path", list(HOST_SPELLING_ELSEWHERE.values()), ids=list(HOST_SPELLING_ELSEWHERE)
)
def test_ctl_host_spelling_protected_name_elsewhere_stays_suspicious(srv, path):
    r = got(srv, path, os_version=HOST_SPELLING)
    assert r["verdict"] == "SUSPICIOUS", r
    assert r["path_in_baseline"] is False, r


# Five builds, each with notepad.exe in System32. Newest first by build number:
# W11, WS2022, W10 22H2, W10 1507, W81 (by name, or by build number as text, the
# order differs)
MANY = {
    "W10_1507_Pro_20150729_10240": "10240",
    "W10_22H2_Pro_20230101_19045.2486": "19045.2486",
    "W11_23H2_Pro_20240101_22631.2861": "22631.2861",
    "W81_Update_Pro_20140101_9600.17031": "9600.17031",
    "WS2022_21H2_Standard_20230101_20348.1607": "20348.1607",
}
LINE_CAP = 320  # the longest the line may be, whatever the build names
NOTEPAD = r"C:\Windows\System32\notepad.exe"


def serve_builds(root, builds: dict[str, str]) -> WindowsTriageServer:
    """A server whose baseline holds System32 notepad.exe on each build given."""
    kg = KnownGoodDB(root / "known_good.db", read_only=False)
    kg.init_schema()
    for name, number in builds.items():
        kg.add_os_version(name, "Windows", "Pro", None, number, "x64", "FileHashes.csv")
        row = {"path": NOTEPAD, "sha256": None, "file_size": 1}
        kg.upsert_files_batch([row], name, "FileHashes.csv")
    kg.connect().commit()
    kg.close()
    ctx = ContextDB(root / "context.db", read_only=False)
    ctx.init_schema()
    ctx.close()
    import_process_expectations(db_path=root / "context.db", yaml_path=YAML)
    config = Config(data_dir=root, known_good_db=root / "known_good.db",
                    context_db=root / "context.db", registry_db=root / "absent_registry.db",
                    skip_db_validation=False, cache_size=0)  # fmt: skip
    return WindowsTriageServer(config=config)


def test_red_many_builds_give_the_count_the_newest_and_three_names(tmp_path):
    srv = serve_builds(tmp_path, MANY)
    r = got(srv, NOTEPAD, os_version=HOST_SPELLING)
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "medium"), r
    newest = [
        "W11_23H2_Pro_20240101_22631.2861",
        "WS2022_21H2_Standard_20230101_20348.1607",
        "W10_22H2_Pro_20230101_19045.2486",
    ]
    said = f"5 baseline builds, newest first: {', '.join(newest)} and 2 more"
    assert host_build_line(r) == HOST_BUILD_SAID + said + HOST_BUILD_TAIL, r


def test_red_long_build_names_keep_the_line_under_its_cap(tmp_path):
    builds = {f"W10_22H2_Pro_{i}_{'x' * 200}": f"19045.{i}" for i in range(5)}
    srv = serve_builds(tmp_path, builds)
    line = host_build_line(got(srv, NOTEPAD, os_version=HOST_SPELLING))
    assert line is not None
    assert len(line) <= LINE_CAP, len(line)
    assert line.startswith(HOST_BUILD_SAID + "5 baseline builds, newest first: "), line
    assert line.endswith(HOST_BUILD_TAIL), line


def test_ctl_a_spelling_naming_the_build_matches_the_path(srv):
    r = got(srv, r"C:\Windows\System32\svchost.exe", os_version="W10_22H2")
    assert (r["verdict"], r["confidence"]) == ("EXPECTED", "high"), r


def test_red_x86_identity_without_os_version_is_a_known_identity(srv):
    # the baseline holds the x86 identity (on the 32-bit build): with no
    # os_version it counts
    assert got(srv, own_sxs("cmd.exe", arch="x86"))["verdict"] == "UNKNOWN"


# --- GUARD: near misses of an own component folder, SUSPICIOUS before and after --

GUARD = {
    # a version the baseline has with a folder hash it hasn't; a version
    # that isn't four numbers
    "forged-hash": (own_sxs("svchost.exe", folder_hash="fedcba9876543210", version=VERSION), None),
    "version-x": (own_sxs("svchost.exe", version="x"), None),
    # an identity only a 32-bit build holds, on a 64-bit build
    "x86-on-64-bit": (own_sxs("cmd.exe", arch="x86"), W10),
}  # fmt: skip


@pytest.mark.parametrize("path, os_version", list(GUARD.values()), ids=list(GUARD))
def test_guard_near_miss_stays_suspicious(srv, path, os_version):
    args = {"os_version": os_version} if os_version else {}
    r = got(srv, path, **args)
    assert r["verdict"] == "SUSPICIOUS", r


# --- foreign folders stay SUSPICIOUS -------------------------------------------

COMP_SVC = comp("amd64", "services-svchost", VERSION, COMPONENTS["svchost.exe"][1])
FAKE_SVC = comp("amd64", "services-svchost", FAKE_VERSION, FAKE_HASH)
VENDOR = "amd64_vendor-thing_0000000000000000_1.0.0.0_none_0000000000000000"
# fmt: off
FOREIGN = {
    # the whole folder name must match: a trailing dot or space
    "trailing-dot": f"{SXS}{FAKE_SVC}.\\svchost.exe",
    "trailing-space": f"{SXS}{FAKE_SVC} \\svchost.exe",
    # one level under WinSxS only
    "subfolder-of-real": f"{SXS}{COMP_SVC}\\sub\\svchost.exe",
    "subfolder-of-fake": f"{SXS}{FAKE_SVC}\\f\\svchost.exe",
    "temp-inflight": f"{SXS}Temp\\InFlight\\{FAKE_SVC}\\svchost.exe",
    "backup": f"{SXS}Backup\\{FAKE_SVC}\\svchost.exe",
    "unc": f"\\\\server\\c$\\Windows\\WinSxS\\{FAKE_SVC}\\svchost.exe",
    "dotdot": f"{SXS}..\\WinSxS\\{FAKE_SVC}\\svchost.exe",
    # another file's component
    "lsass-in-svchost-component": own_sxs("lsass.exe", component_of="svchost.exe"),
    "sethc-in-utilman-component": own_sxs("sethc.exe", component_of="utilman.exe"),
    # components and folders the baseline never held the file in
    "vendor-component": f"{SXS}{VENDOR}\\svchost.exe",
    "notepad-component": f"{SXS}{comp('amd64', 'notepad', FAKE_VERSION, FAKE_HASH)}\\cmd.exe",
    "winsxs-temp": f"{SXS}Temp\\cmd.exe",
    "winsxs-root": f"{SXS}cmd.exe",
}
# fmt: on


@pytest.mark.parametrize("path", list(FOREIGN.values()), ids=list(FOREIGN))
def test_ctl_foreign_winsxs_folder_stays_suspicious(srv, path):
    r = got(srv, path)
    assert r["verdict"] == "SUSPICIOUS", r


def test_ctl_system32_cmd_expected(srv):
    assert got(srv, r"C:\Windows\System32\cmd.exe")["verdict"] in EXPECTED
