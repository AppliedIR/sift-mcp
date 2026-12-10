"""Which host names are one machine, how sure that is, and what to call it.

`propose(state)` reads a case's fold (see host_identity) and groups the host
names its evidence gave into proposed machines:

- **certain**: names one artifact gives together (one SYSTEM hive's
  ComputerName, Tcpip Hostname and Hostname.Domain), and spelling-equal names
  with artifact evidence on both sides;
- **proposed**: a unit's own names that are close to each other (equal once a
  DNS suffix, a collection or date token, a Velociraptor wrapper or NetBIOS
  truncation is set aside; never by edit distance), equal short names with
  compatible domains across units (a shared machine id never joins units);
- **flagged**: names never grouped (generic or default names, values that
  aren't host names, unusual characters, near spellings) and groups the
  examiner should look at (conflicting domains, a unit whose folder name
  matches none of its own names, thin evidence, not on the host list, or on
  it only by names that can't confirm it).

Names from forwarded event logs and per-row host columns are their own
machines, never the collector's. A name whose only support is an argument,
a file name or a file the AI can write is never certain, and never confirms
a machine.

Every pair still waits for the examiner, except one way: a group whose
artifact-evidenced names match exactly one entry of the examiner's host
list, with no flag, confirms automatically (`apply_host_list`).
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from sift_common import host_gate
from sift_common import host_identity as hi

CERTAIN = "certain"
PROPOSED = "proposed"
FLAGGED = "flagged"

AI_ORIGINS = hi.AI_ORIGINS | {"file-name"}
ARGUMENT = "argument"  # the run's hostname argument (a folder named for its host)

_GENERIC = {
    "localhost",
    "localhost.localdomain",
    "ubuntu",
    "kali",
    "debian",
    "minwinpc",
}
_GENERIC_PREFIX = re.compile(r"^(win-|desktop-|minint-|ec2amaz-|ip-)", re.I)
_NOT_HOST = {"", "-", ".", "n/a", "na", "null", "none", "unknown"}
_IPV4 = re.compile(
    r"^\d{1,3}(\.\d{1,3}){3}$"
)  # zero-padded too, which ipaddress refuses
_COLLECTION = re.compile(r"([-_](triage|mem|memory))$")
_DATE = re.compile(r"([-_]\d{8}(t\d{6})?)$")
_VELOCIRAPTOR = re.compile(
    r"^collection-(.+?)-\d{4}-\d{2}-\d{2}t\d{2}[_:]\d{2}[_:]\d{2}z?$"
)

FLAG_GENERIC = "a generic or default name"
FLAG_NOT_HOST = "not a host name"
FLAG_CHARS = "unusual characters"
FLAG_DOMAINS = "the same short name in different domains"
FLAG_FOLDER = (
    "a possible rename or misfiled evidence: the folder name matches none of its names"
)
FLAG_THIN = "thin evidence: one source only"
FLAG_AI_ONLY = "named only by an argument, a file name or a file the AI can write"
FLAG_SHARED = "shared by more than one machine (a template or clone name?)"
FLAG_NOT_LISTED = "not on the host list"
# On the list by spelling, but only by names that never confirm a machine:
# the text names each origin present, in this order (listed_only_by).
FLAG_LISTED_PREFIX = "on the host list, but named only by "
FLAG_LISTED_SUFFIX = ": confirm it yourself"
LISTED_BY = (
    (hi.FOLDER, "a folder name"),
    (ARGUMENT, "the run's host argument"),
    ("file-name", "a file name"),
    ("unregistered", "an unregistered file"),
    ("ai", "evidence the AI registered"),
)
FLAG_NEAR = "a near spelling of another name"

# The host list's own names are kept under one pseudo unit.
LIST_UNIT = hi.unit_key("the examiner's host list")

# Whether the examiner's host list confirms matching units by itself. Off,
# its matches are shown as proposals the examiner confirms.
LIST_AUTO_CONFIRM = True
FLAG_LISTED = "confirmed by the examiner's host list"


def is_address(value) -> bool:
    """An IP address, which never names a machine: once spelled as names are
    compared (a trailing dot off) and brackets and a trailing port are taken
    off, a dotted quad (zero-padded too) or one `ipaddress` reads (it reads a
    zone index, `%eth0`, itself; an IPv4-mapped IPv6 address is one too)."""
    import ipaddress

    s = hi.spelling(value)
    if s.startswith("[") and "]" in s:  # [v6] or [v6]:port
        s = s[1 : s.index("]")]
    elif s.count(":") == 1:  # v4:port (a v6 address has two or more)
        s = s.split(":", 1)[0]
    if _IPV4.match(s):
        return True
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return False
    return True


_is_ip = is_address  # (the list's name for it)


# --------------------------------------------------------------------------
# Names


def code_points(name: str) -> str:
    """Each character outside printable ASCII as U+XXXX."""
    return " ".join(
        f"U+{ord(c):04X}" for c in name if not (c.isascii() and c.isprintable())
    )


def name_flags(raw: str) -> list[str]:
    """Why a name is never grouped with another."""
    s = hi.spelling(raw)
    flags = []
    if s in _NOT_HOST or is_address(s):
        flags.append(FLAG_NOT_HOST)
    elif "\\" in s or s.endswith("$") or "@" in s or " " in s:
        flags.append(FLAG_NOT_HOST)  # account forms, sentences
    elif s in _GENERIC or _GENERIC_PREFIX.match(s):
        flags.append(FLAG_GENERIC)
    if code_points(raw):
        flags.append(f"{FLAG_CHARS}: {code_points(raw)}")
    return flags


def generic_only(raw: str) -> bool:
    """A template name with nothing else wrong with it: it names its own
    unit's machine, never one across units."""
    return name_flags(raw) == [FLAG_GENERIC]


def core(raw: str) -> str:
    """A name with what isn't the machine set aside: its DNS suffix,
    collection and date tokens, and a Velociraptor collection wrapper."""
    s = hi.spelling(raw)
    m = _VELOCIRAPTOR.match(s)
    if m:
        s = m.group(1)
    s = s.split(".", 1)[0]
    for _ in range(2):
        s = _DATE.sub("", s)
        s = _COLLECTION.sub("", s)
    return s


def close(a: str, b: str) -> bool:
    """Two names of one machine within one unit: equal cores, or a NetBIOS
    name (15 characters) that is the start of the other."""
    ca, cb = core(a), core(b)
    if not ca or not cb:
        return False
    if ca == cb:
        return True
    short, long_ = sorted((ca, cb), key=len)
    return len(short) == 15 and long_.startswith(short)


def domains_compatible(a: str, b: str) -> bool:
    _, da = hi.split_name(a)
    _, db = hi.split_name(b)
    return not da or not db or da == db


# --------------------------------------------------------------------------
# Near spellings (once per new name)


def _similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        prev = cur
    return 1.0 - prev[-1] / max(len(a), len(b))


def _bucket(core_name: str) -> tuple[str, int]:
    return re.sub(r"\D", "", core_name), len(core_name)


def near_hints(state: hi.HostState, new_pairs: list[tuple[str, str]]) -> list[dict]:
    """Hint records for names that are near spellings (≥ 0.85) of a name the
    case already holds. Only names with the same digits and a length within
    two are compared, so a case of thousands of names stays quick; names
    whose digits differ are different machines (WKS01, WKS02)."""
    by_bucket: dict[tuple[str, int], set[str]] = {}
    for _, raw in state.names:
        c = core(raw)
        if c:
            by_bucket.setdefault(_bucket(c), set()).add(c)
    out = []
    for unit, raw in new_pairs:
        c = core(raw)
        if not c or name_flags(raw):
            continue
        digits, length = _bucket(c)
        for n in range(length - 2, length + 3):
            for other in sorted(by_bucket.get((digits, n), ())):
                if other != c and _similarity(c, other) >= 0.85:
                    out.append({"kind": "hint", "unit": unit, "raw": raw, "near": other,
                                "score": round(_similarity(c, other), 2)})  # fmt: skip
        by_bucket.setdefault((digits, length), set()).add(
            c
        )  # and against later new names
    return out


# --------------------------------------------------------------------------
# The proposal


@dataclass
class Group:
    pairs: list[tuple[str, str]]
    tier: str
    canonical: str
    machine: str | None = None  # the confirmed or bound machine it joins, if any
    flags: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    list_entry: str | None = None
    auto_confirm: bool = False
    list_entry_id: tuple = ()  # the entry's identity (`entry_id`); not shown

    def to_dict(self) -> dict:
        return {
            "pairs": [list(p) for p in self.pairs],
            "tier": self.tier,
            "canonical": self.canonical,
            "machine": self.machine,
            "flags": list(self.flags),
            "conflicts": list(self.conflicts),
            "list_entry": self.list_entry,
            "auto_confirm": self.auto_confirm,
        }


@dataclass
class _Pair:
    unit: str
    raw: str
    evidence: list[str]
    origins: set[str]

    @property
    def artifact(self) -> bool:
        return hi.ARTIFACT in self.origins

    @property
    def ai_only(self) -> bool:
        return bool(self.origins) and self.origins <= AI_ORIGINS

    @property
    def hive(self) -> bool:
        return any(e.startswith("SYSTEM ") for e in self.evidence)

    @property
    def folder(self) -> bool:
        return hi.FOLDER in self.origins

    @property
    def forwarded(self) -> bool:
        """Only from forwarded logs: another machine's events."""
        return bool(self.evidence) and all(
            e.lower().startswith("forwardedevents") for e in self.evidence
        )

    def foreign_by_evidence(self) -> bool:
        """Only from rows or forwarded logs: another machine's name."""
        return bool(self.evidence) and all(
            e.endswith("host column") or e.lower().startswith("forwardedevents")
            for e in self.evidence
        )


class _UF:
    def __init__(self):
        self.parent: dict = {}
        self.proposed: dict = {}
        # each group's own sets (its domains, machine ids, confirmed machines),
        # merged on union, so a check never rescans every name
        self.sets: dict = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def of(self, x, key: str) -> set:
        return self.sets.get(self.find(x), {}).get(key, set())

    def union(self, a, b, certain: bool) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return  # already one machine: a weaker reason changes nothing
        big, small = self.sets.get(ra, {}), self.sets.pop(rb, {})
        if sum(map(len, small.values())) > sum(map(len, big.values())):
            big, small = small, big  # the smaller merged into the larger
        for key, values in small.items():
            big.setdefault(key, set()).update(values)
        self.sets[ra] = big
        self.parent[rb] = ra
        self.proposed[ra] = (
            self.proposed.get(ra, False)
            or self.proposed.get(rb, False)
            or (not certain)
        )


def _list_entries(state: hi.HostState) -> list[dict]:
    entries = (state.host_list or {}).get("entries") or []
    return [e for e in entries if isinstance(e, dict) and e.get("name")]


# An entry's names, their compare forms and its domain, worked out once: the
# bulk doors ask about every name against every entry. Keyed by the entry's
# id with the entry itself kept, so an id is never reused while it's here.
_ENTRY_INFO: dict[int, tuple[dict, tuple]] = {}
_ENTRY_INFO_MAX = 100_000


def _entry_info(entry: dict) -> tuple:
    """(names, their spellings, their short names, the entry's domain)."""
    hit = _ENTRY_INFO.get(id(entry))
    if hit is not None and hit[0] is entry:
        return hit[1]
    names = [entry["name"], *([entry["fqdn"]] if entry.get("fqdn") else []),
             *(entry.get("aliases") or [])]  # fmt: skip
    names = tuple(n for n in names if isinstance(n, str) and n and not _is_ip(n))
    splits = [hi.split_name(n) for n in names]
    info = (
        names,
        tuple(hi.spelling(n) for n in names),
        tuple(sp[0] for sp in splits),
        next((sp[1] for sp in splits if sp[1]), ""),
    )
    if len(_ENTRY_INFO) >= _ENTRY_INFO_MAX:
        _ENTRY_INFO.clear()
    _ENTRY_INFO[id(entry)] = (entry, info)
    return info


def _entry_names(entry: dict) -> list[str]:
    return list(_entry_info(entry)[0])


def entry_domain(entry: dict) -> str:
    """The domain a list entry names: its FQDN's, else its name's."""
    return _entry_info(entry)[3]


def entry_id(entry: dict) -> tuple[str, str]:
    """A list entry's identity: its name's spelling and its domain. Two
    entries of one name in different domains are two machines."""
    return hi.spelling(entry["name"]), entry_domain(entry)


def list_matches(raw: str, entries: list[dict]) -> list[dict]:
    """The list entries a name matches: spelling-equal to its name, FQDN or
    an alias, or the same short name where the domains are equal once both
    have one; an entry's FQDN gives the whole entry its domain. A value that
    is an IP address is never a host name."""
    if _is_ip(raw):
        return []
    s = hi.spelling(raw)
    short, domain = hi.split_name(raw)
    found = []
    # only entries holding the short name can match (equal spellings have equal
    # short names); the test is the same, in the list's order
    for i in _entries_index(entries).get(short, ()):
        e = entries[i]
        _, spellings, shorts, ed = _entry_info(e)
        if any(sp == s or (sh == short and (not domain or not ed or domain == ed))
               for sp, sh in zip(spellings, shorts, strict=True)):  # fmt: skip
            found.append(e)
    return found


# The index of the last few entry lists asked about (a pass asks about many
# names against one list), each kept with its list so its id isn't reused.
_INDEX: dict[int, tuple[list, tuple[dict, int]]] = {}
_INDEX_MAX = 8


def _entries_index(entries: list[dict]) -> dict[str, list[int]]:
    """Short name -> the positions of the entries holding it, ascending."""
    hit = _INDEX.get(id(entries))
    if hit is not None and hit[0] is entries and len(entries) == hit[1][1]:
        return hit[1][0]
    by_short: dict[str, list[int]] = {}
    for i, e in enumerate(entries):
        for sh in dict.fromkeys(_entry_info(e)[2]):
            by_short.setdefault(sh, []).append(i)
    if len(_INDEX) >= _INDEX_MAX:
        _INDEX.clear()
    _INDEX[id(entries)] = (entries, (by_short, len(entries)))
    return by_short


def propose(state: hi.HostState) -> list[Group]:
    """The case's machines as the evidence suggests them: every machine that
    holds pairs, and every group of names still waiting for the examiner."""
    pairs = {
        p: _Pair(
            p[0], p[1], list(info.get("evidence") or []), set(info.get("origins") or [])
        )
        for p, info in state.names.items()
        if p[0] != LIST_UNIT
    }
    uf = _UF()
    for p in pairs:
        uf.find(p)
    # never grouped: names flagged as no host name, and names the examiner
    # marked not a host, which are never a link between units or to a machine
    never = {p for p in pairs if name_flags(p[1]) or _not_a_host(state, p)}
    hinted = {(h.get("unit"), h.get("raw")) for h in state.hints}

    # Forwarded logs and row columns: another machine's names, unless the
    # unit also gives the name itself.
    by_unit: dict[str, list[tuple[str, str]]] = {}
    for p in pairs:
        by_unit.setdefault(p[0], []).append(p)
    foreign = set()
    for ps in by_unit.values():
        own = [p for p in ps if not pairs[p].foreign_by_evidence()]
        for p in ps:
            if pairs[p].foreign_by_evidence() and not any(
                close(p[1], o[1]) for o in own
            ):
                foreign.add(p)

    # The machines each unit's own names are confirmed to. Units confirmed to
    # different machines are never joined by a name they share: images built
    # from one template carry its names. Only a unit's own names carry it: a
    # forwarded name never the collector's.
    confirmed: dict[str, set] = {}
    for p in pairs:
        m = state.machine_of_pair(*p)
        if p not in foreign and m is not None and m.state == hi.CONFIRMED:
            confirmed.setdefault(p[0], set()).add(m.id)
    # Each name's own sets, merged as groups join (`_UF.sets`). A name's
    # confirmed machine is its binding's when that machine is confirmed;
    # otherwise a name of the unit's own carries the unit's, a forwarded one none.
    for p in pairs:
        guid = str((state.units.get(p[0]) or {}).get("machine_guid") or "").lower()
        m = state.machine_of_pair(*p)
        own = {m.id} if m is not None and m.state == hi.CONFIRMED else set()
        unbound = set() if p in foreign else set(confirmed.get(p[0], ()))
        uf.sets[p] = {"domains": {hi.split_name(p[1])[1]} - {""}, "ids": {guid} - {""},
                      "confirmed": own or unbound}  # fmt: skip

    def groupable(
        p,
    ) -> bool:  # a near spelling is only a hint: no rule joins it to its match
        return p not in never

    # Within a unit: one hive's names (certain), close own names (proposed).
    for ps in by_unit.values():
        own = [p for p in ps if p not in foreign and groupable(p)]
        hive = [p for p in own if pairs[p].hive]
        for a, b in zip(hive, hive[1:], strict=False):
            uf.union(a, b, certain=True)
        for i, a in enumerate(own):
            for b in own[i + 1 :]:
                if close(a[1], b[1]) and domains_compatible(a[1], b[1]):
                    uf.union(a, b, certain=hi.spelling(a[1]) == hi.spelling(b[1]))

    # Across units: spelling-equal artifact names (certain), equal short
    # names (collection and date tokens set aside) with compatible domains
    # (proposed).
    shared: set = set()

    def confirmed_apart(a, b) -> bool:
        ma, mb = uf.of(a, "confirmed"), uf.of(b, "confirmed")
        return bool(ma) and bool(mb) and ma != mb

    def may_join(a, b) -> bool:
        """One machine only if the domains and machine ids agree, and the
        examiner hasn't confirmed the two sides as different machines."""
        if confirmed_apart(a, b):
            shared.update({a, b})  # left apart, and said so
            return False
        if len(uf.of(a, "ids") | uf.of(b, "ids")) > 1:
            return False
        return len(uf.of(a, "domains") | uf.of(b, "domains")) <= 1

    ordered = sorted(p for p in pairs if groupable(p))
    by_spelling: dict[str, list] = {}
    by_short: dict[str, list] = {}
    for p in ordered:
        by_spelling.setdefault(hi.spelling(p[1]), []).append(p)
        by_short.setdefault(core(p[1]), []).append(p)  # tokens and DNS suffix set aside
    for group in by_spelling.values():
        for a, b in zip(group, group[1:], strict=False):
            if pairs[a].artifact and pairs[b].artifact and a[0] != b[0]:
                if may_join(a, b):
                    uf.union(a, b, certain=True)
    for group in by_short.values():
        for a, b in zip(group, group[1:], strict=False):
            if a[0] == b[0] or uf.find(a) == uf.find(b):
                continue
            if may_join(a, b):
                uf.union(a, b, certain=False)

    # Groups, and what each already is. A group of names that no longer hold
    # their units (`host_gate.released`) and that nothing binds waits for no one.
    groups: dict = {}
    for p in sorted(pairs):
        groups.setdefault(uf.find(p), []).append(p)
    # A name of more than one machine (a template or clone build): two units
    # that hold it as an own name are apart each way, each with an own name in
    # another group that holds none of the other's own names.
    own_in: dict[str, set] = {}
    for p in pairs:
        if p not in foreign and p not in never:
            own_in.setdefault(p[0], set()).add(uf.find(p))
    for r, ps in groups.items():
        us = sorted({p[0] for p in ps if p not in foreign and p not in never})
        a = [own_in.get(u, set()) - {r} for u in us]
        if any(a[i] - a[j] and a[j] - a[i] for i in range(len(us)) for j in range(i)):
            shared.update(ps)
    free = host_gate.released(state)
    groups = {
        r: ps
        for r, ps in groups.items()
        if not set(ps) <= free or any(p in state.bindings for p in ps)
    }
    entries = _list_entries(state)
    result: list[Group] = []
    taken = {hi.spelling(m.canonical) for m in state.machines.values()}
    next_n: dict = {}  # each name's "(n)" count so far
    for root, ps in sorted(groups.items(), key=lambda kv: kv[1][0]):
        bound = sorted({state.bindings[p] for p in ps if p in state.bindings})
        machines = sorted({state.key_machine.get(k) for k in bound} - {None})
        g = Group(
            pairs=ps, tier=PROPOSED if uf.proposed.get(root) else CERTAIN, canonical=""
        )
        if len(machines) == 1:
            m = state.machines[machines[0]]
            g.machine, g.canonical = m.id, m.canonical
        elif len(machines) > 1:
            g.flags.append("names of more than one machine: confirm, or merge them")
        flags = _group_flags(g, ps, pairs, state, by_unit, foreign, never, hinted)
        g.flags.extend(f for f in flags if f not in g.flags)
        if shared & set(ps):
            g.flags.append(FLAG_SHARED)
        if g.flags:
            g.tier = FLAGGED if not g.machine else g.tier
        matched = _match_entries(g, ps, pairs, entries, state)
        if entries and not matched:
            g.flags.append(_unmatched_flag(ps, pairs, entries, state))
        elif len(matched) == 1:
            g.list_entry, g.list_entry_id = matched[0]["name"], entry_id(matched[0])
        elif len(matched) > 1:
            g.conflicts.append(
                "matches more than one host-list entry: "
                + ", ".join(sorted(e["name"] for e in matched))
            )
        if not g.canonical:
            g.canonical = _canonical(g, ps, pairs, taken, next_n)
            taken.add(hi.spelling(g.canonical))
        result.append(g)
    _list_conflicts(result, pairs, state, entries)
    # The list confirms per unit, never per group (`list_bindings`); a group
    # here says which of its units it would confirm.
    judged = {r["unit"] for r in list_bindings(state, {p[0] for p in pairs})}
    for g in result:
        g.auto_confirm = bool(judged & {p[0] for p in g.pairs})
    return result


def _group_flags(g, ps, pairs, state, by_unit, foreign, never, hinted) -> list[str]:
    flags: list[str] = []
    for p in ps:
        if p in never:
            flags.extend(name_flags(p[1]))
        if p in hinted:
            near = sorted(
                {
                    str(h["near"])
                    for h in state.hints
                    if (h.get("unit"), h.get("raw")) == p
                }
            )
            flags.append(f"{FLAG_NEAR}: {', '.join(near)}")
    shorts: dict[str, set] = {}
    for p in ps:
        short, domain = hi.split_name(p[1])
        if domain:
            shorts.setdefault(short, set()).add(domain)
    if any(len(ds) > 1 for ds in shorts.values()):
        flags.append(FLAG_DOMAINS)
    # a unit whose folder name matches none of its own artifact names
    for unit in {p[0] for p in ps}:
        own = [q for q in by_unit[unit] if q not in foreign]
        folder = [q for q in own if pairs[q].folder]
        artifact = [q for q in own if pairs[q].artifact and q not in never]
        if (
            folder
            and artifact
            and not any(close(f[1], a[1]) for f in folder for a in artifact)
        ):
            flags.append(FLAG_FOLDER)
    sources = {e for p in ps for e in pairs[p].evidence}
    if len(sources) <= 1 and not g.machine:
        flags.append(FLAG_THIN)
    if all(pairs[p].ai_only for p in ps):
        flags.append(FLAG_AI_ONLY)
    return list(dict.fromkeys(flags))


def _match_entries(g, ps, pairs, entries, state=None) -> list[dict]:
    found: dict[str, dict] = {}
    for p in ps:
        if not pairs[p].artifact or pairs[p].ai_only:
            continue  # only evidence the examiner put in the case names a list entry
        if state is not None and _not_a_host(state, p):
            continue  # nor a name marked not a host
        for e in list_matches(p[1], entries):
            found[entry_id(e)] = e
    return list(found.values())


def _unmatched_flag(ps, pairs, entries, state) -> str:
    """Why a group matched no list entry: none of its evidence's names is on
    the list by spelling, or the ones that are can't confirm it: the flag
    names the origins of those. A name marked not a host doesn't count, nor
    the list's own names."""
    origins: set[str] = set()
    for p in ps:
        if p[0] == LIST_UNIT or _not_a_host(state, p):
            continue
        if list_matches(p[1], entries):
            origins |= pairs[p].origins
    return listed_only_by(origins) or FLAG_NOT_LISTED


def listed_only_by(origins) -> str:
    """The flag for a name on the host list only by these origins: each one
    present, joined with "and"; "" when none of them has a phrase."""
    named = [text for origin, text in LISTED_BY if origin in origins]
    if not named:
        return ""
    return FLAG_LISTED_PREFIX + " and ".join(named) + FLAG_LISTED_SUFFIX


def _list_conflicts(groups: list[Group], pairs, state, entries) -> None:
    """Two groups matching one list entry are a conflict when their domains
    or machine ids disagree: also against machines already confirmed for it."""
    by_entry: dict[tuple, list[Group]] = {}
    for g in groups:
        if g.list_entry:
            by_entry.setdefault(g.list_entry_id, []).append(g)
    for gs in by_entry.values():
        entry = gs[0].list_entry
        if len(gs) < 2:
            continue
        domains = set()
        ids = set()
        for g in gs:
            domains |= {hi.split_name(p[1])[1] for p in g.pairs} - {""}
            for unit in {p[0] for p in g.pairs}:
                guid = (state.units.get(unit) or {}).get("machine_guid")
                if guid:
                    ids.add(str(guid).lower())
        if len(domains) > 1 or len(ids) > 1:
            why = "different domains" if len(domains) > 1 else "different machine ids"
            for g in gs:
                g.conflicts.append(
                    f"host-list entry {entry} is matched by evidence with {why}"
                )


def _canonical(g: Group, ps, pairs, taken: set[str], next_n: dict | None = None) -> str:
    """The list name; else the hive's Hostname.Domain; else the most
    frequent FQDN; else the hive's ComputerName or the folder name; else the
    first name. A second machine of a taken name gets its FQDN, or
    `<name> (<domain>)`, or `<name> (n)`: `next_n` keeps where each name's
    count stopped, so many groups of one name stay linear."""
    hive_fqdn = [
        p[1] for p in ps if any("Hostname+Domain" in e for e in pairs[p].evidence)
    ]
    names = [p[1] for p in ps]
    fqdns = sorted({n for n in names if "." in n}, key=lambda n: (-names.count(n), n))
    hive_name = [
        p[1] for p in ps if any(e.endswith("ComputerName") for e in pairs[p].evidence)
    ]
    folder = [p[1] for p in ps if pairs[p].folder]
    first = g.list_entry or (hive_fqdn or fqdns or hive_name or folder or [ps[0][1]])[0]
    if hi.spelling(first) not in taken:
        return first
    for fq in fqdns:
        if hi.spelling(fq) not in taken:
            return fq
    short, domain = hi.split_name(first)
    if domain and hi.spelling(f"{first.split('.')[0]} ({domain})") not in taken:
        return f"{first.split('.')[0]} ({domain})"
    counts = next_n if next_n is not None else {}
    n = counts.get(hi.spelling(first), 2)
    while hi.spelling(f"{first} ({n})") in taken:
        n += 1
    counts[hi.spelling(first)] = n + 1
    return f"{first} ({n})"


def own_best_name(state: hi.HostState, ps) -> str:
    """The best name among one unit's own names `ps`, as `_canonical` picks
    a group's: the hive's Hostname.Domain, else the most frequent FQDN, else
    the hive's ComputerName or the folder name, else the first; ties go by
    the names themselves."""
    ps = sorted(ps, key=lambda p: (hi.spelling(p[1]), p[1]))
    info = {p: state.names.get(p) or {} for p in ps}

    def ev(p):
        return info[p].get("evidence") or []

    names = [p[1] for p in ps]
    hive_fqdn = [p[1] for p in ps if any("Hostname+Domain" in e for e in ev(p))]
    fqdns = sorted({n for n in names if "." in n}, key=lambda n: (-names.count(n), n))
    hive_name = [p[1] for p in ps if any(e.endswith("ComputerName") for e in ev(p))]
    folder = [p[1] for p in ps if hi.FOLDER in (info[p].get("origins") or [])]
    return (hive_fqdn or fqdns or hive_name or folder or names)[0]


def list_rows(state: hi.HostState, waiting: list[Group]) -> list[dict]:
    """Each host-list entry, in the list's order, with what evidence it has:
    {name, fqdn, machines [{canonical, state}], proposed}. A machine is the
    entry's when its canonical name or one of its evidence names matches the
    entry; `proposed` when a waiting group names the entry. A group that
    matches two entries names neither (it waits as a conflict)."""
    entries = _list_entries(state)
    at = {id(e): i for i, e in enumerate(entries)}
    found: list[list] = [[] for _ in entries]
    for m in sorted(state.machines.values(), key=lambda m: hi.spelling(m.canonical)):
        names = {m.canonical, *(p[1] for p in m.pairs if not _not_a_host(state, p))}
        hits = {at[id(e)] for n in names for e in list_matches(n, entries)}
        for i in sorted(hits):
            found[i].append({"canonical": m.canonical, "state": m.state})
    named = {g.list_entry_id for g in waiting if g.list_entry}
    return [
        {
            "name": e["name"],
            "fqdn": e.get("fqdn", ""),
            "machines": found[i],
            "proposed": entry_id(e) in named,
        }
        for i, e in enumerate(entries)
    ]


# --------------------------------------------------------------------------
# The host list


# A header row's cells, casefolded with spaces, `_` and `-` dropped, best first
_HOST_HEADERS = ("hostname", "computername", "devicename", "machinename", "host",
                 "computer", "device", "machine", "name")  # fmt: skip
_FQDN_HEADERS = ("fqdn", "dnshostname", "dnsname")
# Every character str.isspace() is true for except the tab: a TSV row's trim
_SPACE_NOT_TAB = (
    "\n\x0b\x0c\r\x1c\x1d\x1e\x1f \x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
LIST_MAX = 1_000_000  # bytes of a host list's text
SKIPPED_SHOWN = 20  # skipped rows a reply names (it counts them all)
SKIP_IP = "an IP address, not a host name"
SKIP_NO_NAME = "no name in the host column"
SKIP_UNREADABLE = "not a row the CSV reader can read"


def _header_key(cell: str) -> str:
    return re.sub(r"[\s_-]+", "", cell.casefold())


def _column(keys: list[str], ranked: tuple) -> int | None:
    found = [(ranked.index(k), i) for i, k in enumerate(keys) if k in ranked]
    return min(found)[1] if found else None


def parse_host_list(text: str) -> list[dict]:
    """The machines a host list names (see `read_host_list`)."""
    return read_host_list(text)[0]


def read_host_list(text: str) -> tuple[list[dict], list[dict]]:
    """A host list's entries, and the rows skipped with why.

    A first row with a host-name or FQDN column header (Hostname, Host Name,
    ComputerName, Device, FQDN, DNSHostName ...) is a header: each later row,
    read as CSV (TSV when the first row has a tab), gives its host column's
    name and its FQDN column's FQDN, wherever they sit (a row with no
    delimiter reads as a plain line). Without one, a line
    is one machine: a name, and optionally its FQDN (a word with a dot) after
    a comma or whitespace. Blank lines and lines starting with # are skipped;
    an IP address never names a machine."""
    entries: list[dict] = []
    skipped: list[dict] = []
    rows = [(n, line.strip()) for n, line in enumerate(text.splitlines(), 1)]
    rows = [(n, line) for n, line in rows if line and not line.startswith("#")]
    host_col = fqdn_col = None
    delimiter = "\t" if rows and "\t" in rows[0][1] else ","
    if delimiter == "\t":  # a TSV row keeps its tabs: an empty edge cell stays a cell
        lines = text.splitlines()
        rows = [(n, lines[n - 1].strip(_SPACE_NOT_TAB)) for n, _ in rows]
    if rows:
        try:
            keys = [
                _header_key(c)
                for c in next(csv.reader([rows[0][1]], delimiter=delimiter))
            ]
        except csv.Error:
            keys = []
        if len(keys) > 1:  # a lone header word is a plain list's (read below)
            host_col, fqdn_col = (
                _column(keys, _HOST_HEADERS),
                _column(keys, _FQDN_HEADERS),
            )
        if host_col is not None or fqdn_col is not None:
            rows = rows[1:]
    for n, line in rows:
        if host_col is None and fqdn_col is None:
            parts = [x.strip() for x in re.split(r"[,\t ]+", line) if x.strip()]
            if not parts or parts[0].lower() in ("name", "host", "hostname"):
                continue
            name = parts[0]
            # an inventory's second column is an FQDN only with a dot (not its IP)
            fqdn = parts[1] if len(parts) > 1 and "." in parts[1] else ""
        else:
            try:
                cells = [
                    c.strip() for c in next(csv.reader([line], delimiter=delimiter))
                ]
            except csv.Error:
                skipped.append({"line": n, "value": "", "reason": SKIP_UNREADABLE})
                continue
            if len(cells) == 1:  # a row with no delimiter is a plain list's line
                parts = cells[0].split()
                name = parts[0] if parts else ""
                fqdn = parts[1] if len(parts) > 1 and "." in parts[1] else ""
            else:
                fqdn = (
                    cells[fqdn_col]
                    if fqdn_col is not None and fqdn_col < len(cells)
                    else ""
                )
                col = fqdn_col if host_col is None else host_col
                name = cells[col] if col < len(cells) else ""
            if not name:
                skipped.append({"line": n, "value": "", "reason": SKIP_NO_NAME})
                continue
        if _is_ip(name):
            skipped.append({"line": n, "value": name[:200], "reason": SKIP_IP})
            continue
        entry = {"name": unicodedata.normalize("NFC", name)}
        if fqdn and not _is_ip(fqdn):
            entry["fqdn"] = unicodedata.normalize("NFC", fqdn)
        entries.append(entry)
    return entries, skipped


def upload_host_list(case_dir, text: str, examiner: str) -> dict:
    """Record the examiner's host list, then confirm what it names."""
    if not examiner:
        raise hi.HostLogError("a host list needs the examiner who uploads it")
    if hi.unfinished_op(case_dir):  # nothing is recorded while R runs
        raise hi.HostOpRunning("a host rename/merge is running; try again when it ends")
    entries, skipped = read_host_list(text)
    if not entries:  # never replaces the examiner's list with an empty one
        why = Counter(s["reason"] for s in skipped)
        raise ValueError(
            "the host list names no hosts, so the current list is kept"
            + (
                ": " + ", ".join(f"{n} skipped ({r})" for r, n in sorted(why.items()))
                if why
                else ""
            )
        )
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    hi.append_observations(
        case_dir,
        [{"kind": "list", "entries": entries, "sha256": digest, "examiner": examiner}],
    )
    return {
        "entries": len(entries),
        "sha256": digest,
        "skipped": skipped,
        **apply_host_list(case_dir),
    }


# The AI-prepared host list: kept for the examiner to review and upload in the
# Hosts tab. It records nothing in the host logs and confirms nothing.
DRAFT = "host-list-draft.json"


def stage_host_list_draft(case_dir, text: str, source: str = "") -> dict:
    """Keep `text` (a host list in the upload's format) as the case's draft,
    replacing any earlier one, and return its parse."""
    from pathlib import Path

    if len(text.encode("utf-8")) > LIST_MAX:
        raise ValueError(f"the host list is larger than {LIST_MAX} bytes")
    entries, skipped = read_host_list(text)
    doc = {"text": text, "source": source, "entries": len(entries), "t": hi._now()}
    root = Path(case_dir)
    with hi._log_lock(root):
        hi.replace_document(root, DRAFT, doc)
    return {"entries": entries, "skipped": skipped}


def read_host_list_draft(case_dir) -> dict | None:
    """The case's draft host list ({text, source, entries, t}), or None."""
    from pathlib import Path

    from sift_common import file_identity as fi

    path = Path(case_dir) / DRAFT
    try:  # non-blocking, checked on the descriptor
        data = fi.read_document(path, follow=False)
    except FileNotFoundError:
        return None
    except OSError as e:  # a link (O_NOFOLLOW), no permission: named
        raise hi.HostLogError(f"{DRAFT}: unreadable ({e.strerror or e})") from e
    except fi.NotRegularFile as e:
        raise hi.HostLogError(f"{DRAFT}: unreadable: {e}") from e
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise hi.HostLogError(f"{DRAFT}: unreadable ({e})") from e
    if not (isinstance(doc, dict) and isinstance(doc.get("text"), str)
            and isinstance(doc.get("source"), str)
            and isinstance(doc.get("entries"), int)):  # fmt: skip
        raise hi.HostLogError(f"{DRAFT}: not a draft host list")
    return {k: doc[k] for k in ("text", "source", "entries")} | {
        "t": str(doc.get("t", ""))
    }


def clear_host_list_draft(case_dir) -> bool:
    """Drop the case's draft host list; whether there was one."""
    from pathlib import Path

    root = Path(case_dir)
    with hi._log_lock(root):
        try:
            (root / DRAFT).unlink()
        except FileNotFoundError:
            return False
        except OSError as e:  # a folder, no permission: named
            raise hi.HostLogError(
                f"{DRAFT}: can't be removed ({e.strerror or e})"
            ) from e
    return True


def apply_host_list(case_dir, units=None) -> dict:
    """Confirm, under the log lock, what the examiner's host list names:
    each of `units` (every unit in the case when None) that `list_bindings`
    judges. Nothing when the list doesn't confirm by itself."""
    from pathlib import Path

    if not LIST_AUTO_CONFIRM:
        return {"confirmed": []}
    root = Path(case_dir)
    with hi._log_lock(root):
        from sift_common import host_guard

        host_guard.refuse_while_operating(root, "list")
        state = hi.load(root)
        if not _list_entries(state):
            return {"confirmed": []}

        records = list_bindings(state, units)
        # a unit's names for one machine go together or not at all: never the
        # rest of them without the name that links them to it
        kept, refused = list(records), []
        while True:
            found = host_guard.check_binds(state, kept, "list")
            if not found:
                break
            bundles = {(kept[i].get("unit"), kept[i].get("key")) for i, _ in found}
            refused += [(kept[i].get("raw"), why) for i, why in found]
            kept = [r for r in kept if not (r.get("kind") == "bind" and (
                r.get("unit"), r.get("key")) in bundles)]  # fmt: skip
        for rec in kept:
            hi._append_locked(root / hi.OBSERVATIONS, {"t": hi._now(), **rec})
    out = {"confirmed": sorted({r["canonical"] for r in kept if r.get("canonical")})}
    if refused:  # left for the examiner, each with why
        out["refused"] = [{"name": raw, "reason": why} for raw, why in refused]
    return out


def _guid(state: hi.HostState, unit: str) -> str:
    return str((state.units.get(unit) or {}).get("machine_guid") or "").lower()


def _client(state: hi.HostState, unit: str) -> str:
    return str((state.units.get(unit) or {}).get("client_id") or "").lower()


def _not_a_host(state: hi.HostState, p) -> bool:
    return hi.FLAG_NOT_A_HOST in state.pair_flags.get(p, [])


def argument_agrees(origins, raw: str, artifact_names) -> bool:
    """A name only the run's hostname argument gave (a folder named for its
    host) that agrees with the evidence: its spelling is one of the artifact
    names given, or such a name's short name. One way: a full name never
    agrees with a short artifact name. It adds nothing the artifact names
    don't already say."""
    if set(origins or ()) != {ARGUMENT}:
        return False
    s = hi.spelling(raw)
    return bool(s) and any(
        s == hi.spelling(a) or s == hi.split_name(a)[0] for a in artifact_names
    )


def argument_vouched(state: hi.HostState, p, pairs, ps=None) -> bool:
    """`argument_agrees` for the pair `p`, judged by its unit's evidence. It
    may agree with the unit's artifact names among `pairs`, never a
    forwarded log's (another machine's events). And when the unit's own
    evidence names it (a hive, its own logs), one of those names must agree
    too, so the argument never outvotes them."""
    origins = (state.names.get(p) or {}).get("origins") or []
    if set(origins) != {ARGUMENT}:
        return False
    if ps is None:
        ps = _sides(state, p[0])[0]
    own = [
        q[1] for q, x in ps.items()
        if x.artifact and not x.foreign_by_evidence() and not _not_a_host(state, q)
    ]  # fmt: skip
    if own and not argument_agrees(origins, p[1], own):
        return False
    arts = [q[1] for q in pairs if q in ps and ps[q].artifact and not ps[q].forwarded]
    return argument_agrees(origins, p[1], arts)


def _sides(state: hi.HostState, unit: str):
    """A unit's own pairs and the names it holds for other machines (row
    columns, forwarded logs), as `propose` tells them apart."""
    ps = {
        p: _Pair(p[0], p[1], list(i.get("evidence") or []), set(i.get("origins") or []))
        for p, i in state.names.items()
        if p[0] == unit
    }
    own = [p for p, x in ps.items() if not x.foreign_by_evidence()]
    foreign = [
        p for p, x in ps.items()
        if x.foreign_by_evidence() and not any(close(p[1], o[1]) for o in own)
    ]  # fmt: skip
    own = [p for p in ps if p not in foreign]
    return ps, own, foreign


def _eligible(x: _Pair, state: hi.HostState | None = None) -> bool:
    """A name the list may confirm: artifact evidence the examiner put in the
    case (never the AI's), and a host name."""
    if state is not None and _not_a_host(state, (x.unit, x.raw)):
        return False  # a name marked not a host never matches anything
    return x.artifact and not x.ai_only and not name_flags(x.raw)


def list_bindings(state: hi.HostState, units=None) -> list[dict]:
    """The host list's confirmations, judged per unit (never per proposed
    group): the bind records to append. A unit's own names confirm to a list
    entry only when
      1. each is judged for its unit alone;
      2. a name that matches is artifact evidence, never the AI's;
      3. it matches exactly once spelled alike, with equal domains where both
         have one, and none of the unit's names puts it in another domain;
      4. the unit carries no flag (near spelling, two domains, a folder name
         its artifacts contradict, thin evidence, an unusual or non-host name)
         and no other unit with a different machine id or domain matches the
         same entry;
      5. no decision of the examiner's holds any of its names (a machine
         confirmed, a name not a host);
      6. the entry names at most one machine, and the unit joins the one
         already confirmed for it only when its domain, machine id and
         collector client agree;
      7. an IP address is never a host name.
    Names a unit holds for other machines (row columns, forwarded logs) are
    judged one at a time, the same way."""
    entries = _list_entries(state)
    if not entries:
        return []
    wanted = set(state_units(state) if units is None else units) - {LIST_UNIT}
    by_entry_units: dict[
        tuple, list[str]
    ] = {}  # entry identity -> every unit whose own names match it
    sides: dict[str, tuple] = {}
    for unit in state_units(state):
        sides[unit] = _sides(state, unit)
        ps, own, _ = sides[unit]
        for e in {
            entry_id(e)
            for p in own
            if _eligible(ps[p], state)
            for e in list_matches(p[1], entries)
        }:
            by_entry_units.setdefault(e, []).append(unit)
    records: list[dict] = []
    fresh: dict[
        tuple, tuple[str, str]
    ] = {}  # entry identity -> (key, canonical) minted in this pass
    taken: set[str] = set()

    def target(entry: dict, unit: str | None, domains: set[str]):
        """(key, canonical) the entry confirms to, or None when it can't."""
        name, eid = entry["name"], entry_id(entry)
        if eid in fresh:
            return fresh[eid]
        machines = _entry_machines(state, entry)
        if len(machines) > 1:
            return None  # one entry, several machines: the examiner decides
        if machines:
            m = machines[0]
            mdomains = {  # a not-a-host name counts for nothing
                hi.split_name(n)[1]
                for n in (
                    m.canonical,
                    *(p[1] for p in m.pairs if not _not_a_host(state, p)),
                )
            }
            mdomains.discard("")
            if domains and mdomains and domains != mdomains:
                return None
            if unit is not None:
                munits = {p[0] for p in m.pairs if p[0] != LIST_UNIT}
                for get in (_guid, _client):
                    mine = get(state, unit)
                    theirs = {get(state, u) for u in munits} - {""}
                    if mine and theirs and theirs != {mine}:
                        return None
            return m.keys[0], m.canonical
        canonical = state.unique_canonical(name)
        while hi.spelling(canonical) in taken:
            canonical = f"{name} ({len(taken) + 2})"
        taken.add(hi.spelling(canonical))
        fresh[eid] = (hi.new_machine_key(), canonical)
        return fresh[eid]

    def bind(pairs, key, canonical, entry_name):
        for p in pairs:
            records.append({"kind": "bind", "unit": p[0], "raw": p[1],
                            "key": state.bindings.get(p, key), "canonical": canonical,
                            "state": hi.CONFIRMED, "flags": [FLAG_LISTED]})  # fmt: skip
        if hi.spelling(entry_name) != hi.spelling(canonical) and not any(
            r.get("unit") == LIST_UNIT and r.get("raw") == entry_name for r in records
        ):  # the list's spelling, as one of the machine's names
            records.append({"kind": "name", "unit": LIST_UNIT, "raw": entry_name,
                            "evidence": "host list", "origin": "list"})  # fmt: skip
            records.append({"kind": "bind", "unit": LIST_UNIT, "raw": entry_name,
                            "key": key, "state": hi.CONFIRMED})  # fmt: skip

    for unit in sorted(wanted):
        if unit not in sides:
            continue
        ps, own, foreign = sides[unit]
        why = _unit_held(state, unit, ps, own, entries, by_entry_units)
        if why is None:
            listed = [
                p
                for p in own
                if not ps[p].ai_only and (not name_flags(p[1]) or generic_only(p[1]))
            ]
            listed += [
                p for p in own
                if argument_vouched(state, p, listed, ps) and (not name_flags(p[1]) or generic_only(p[1]))
            ]  # fmt: skip
            matched = {entry_id(e): e for p in own if _eligible(ps[p], state)
                       for e in list_matches(p[1], entries)}  # fmt: skip
            (entry,) = matched.values()
            domains = {hi.split_name(p[1])[1] for p in own if ps[p].artifact} - {""}
            held = {state.bindings[p] for p in own if p in state.bindings}
            machines = {state.key_machine.get(k) for k in held}
            if len(machines) > 1:
                pass  # its names hold several machines: the examiner merges them
            elif machines:  # one unconfirmed machine (new, or started now) holds them
                m = state.machine_of_key(next(iter(held)))
                named = _entry_machines(state, entry)
                if entry_id(entry) in fresh:
                    ours = fresh[entry_id(entry)] == (m.keys[0], m.canonical)
                elif not named:  # it becomes the entry's machine, keeping its name
                    fresh[entry_id(entry)] = (m.keys[0], m.canonical)
                    taken.add(hi.spelling(m.canonical))
                    ours = True
                else:  # the entry's machine already: the list confirms it
                    ours = len(named) == 1 and named[0].id == m.id
                if ours:
                    bind(listed, m.keys[0], m.canonical, entry["name"])
            else:
                hit = target(entry, unit, domains)
                if hit is not None:
                    bind(listed, hit[0], hit[1], entry["name"])
        for p in foreign:  # another machine's name, judged alone
            x = ps[p]
            if p in state.bindings or _not_a_host(state, p) or not _eligible(x, state):
                continue
            matched = list_matches(p[1], entries)
            if len(matched) != 1:
                continue
            hit = target(matched[0], None, {hi.split_name(p[1])[1]} - {""})
            if hit is not None:
                bind([p], hit[0], hit[1], matched[0]["name"])
    return records


_proposals: dict[str, tuple[tuple, list]] = {}


def cached_propose(case_dir, state: hi.HostState | None = None) -> list[Group]:
    """`propose` of a case, computed once per state of its host logs: for
    readers (the Hosts tab, Start now), which never append."""
    import os
    from pathlib import Path

    root = Path(case_dir)
    state = state if state is not None else hi.load(root)
    key = str(root.resolve())
    try:  # the logs as they are: a rewritten log of the same length is another log
        at = tuple(
            (st.st_ino, st.st_size)
            for st in (os.stat(root / hi.OBSERVATIONS), os.stat(root / hi.DECISIONS))
        ) + ((state.obs_offset, state.dec_offset),)
    except OSError:
        return propose(state)
    hit = _proposals.get(key)
    if hit is not None and hit[0] == at:
        return hit[1]
    groups = propose(state)
    _proposals[key] = (at, groups)
    return groups


def late_list_binding(state: hi.HostState, unit: str, raw: str):
    """(key, canonical) a name first met while ingesting confirms to, by the
    same rule as `list_bindings` judges another machine's name: one list
    entry, matched exactly, a host name, and the entry naming at most one
    machine, in the name's domain. None otherwise, or with the list's
    confirmation off."""
    if not LIST_AUTO_CONFIRM or name_flags(raw):
        return None
    matched = list_matches(raw, _list_entries(state))
    if len(matched) != 1:
        return None
    machines = _entry_machines(state, matched[0])
    if len(machines) > 1:
        return None
    if machines:
        m = machines[0]
        domain = hi.split_name(raw)[1]
        theirs = {hi.split_name(n)[1] for n in (
            m.canonical, *(p[1] for p in m.pairs if not _not_a_host(state, p)))}  # fmt: skip
        if domain and theirs - {"", domain}:  # judged against the machine
            return None
        return m.keys[0], m.canonical
    return hi.new_machine_key(), state.unique_canonical(matched[0]["name"])


def state_units(state: hi.HostState) -> list[str]:
    return sorted({p[0] for p in state.names} - {LIST_UNIT})


def _unit_held(state, unit, ps, own, entries, by_entry_units) -> str | None:
    """Why the list can't confirm a unit's own names by itself, or None."""
    eligible = [p for p in own if _eligible(ps[p], state)]
    if not eligible:
        return "no artifact name"
    if any(_not_a_host(state, p) for p in own):
        return "the examiner marked a name not a host"
    bound = [state.machine_of_pair(*p) for p in own if p in state.bindings]
    if any(m is not None and m.state == hi.CONFIRMED for m in bound):
        return "a machine the examiner confirmed holds its names"
    matched = {entry_id(e): e for p in eligible for e in list_matches(p[1], entries)}
    if len(matched) != 1:
        return (
            "matches no list entry" if not matched else "matches several list entries"
        )
    (entry,) = matched.values()
    ed = entry_domain(entry)
    short = {hi.split_name(n)[0] for n in _entry_names(entry)}
    for p in own:  # a name of the entry's in another domain: another machine
        s, d = hi.split_name(p[1])
        if s in short and d and ed and d != ed:
            return "a name in another domain"
    # flags on the unit
    if any(
        name_flags(p[1]) and not generic_only(p[1]) for p in own if not ps[p].ai_only
    ):
        return "an unusual or non-host name"
    hinted = {(h.get("unit"), h.get("raw")) for h in state.hints}
    if any(p in hinted for p in own):
        return "a near spelling"
    shorts: dict[str, set] = {}
    for p in own:
        s, d = hi.split_name(p[1])
        if d:
            shorts.setdefault(s, set()).add(d)
    if any(len(ds) > 1 for ds in shorts.values()):
        return FLAG_DOMAINS
    folder = [p for p in own if ps[p].folder]
    artifact = [p for p in own if ps[p].artifact and not name_flags(p[1])]
    if (
        folder
        and artifact
        and not any(close(f[1], a[1]) for f in folder for a in artifact)
    ):
        return FLAG_FOLDER
    if len({e for p in own for e in ps[p].evidence}) <= 1:
        return FLAG_THIN
    # other units matching the same entry with another machine id or domain
    others = [u for u in by_entry_units.get(entry_id(entry), []) if u != unit]
    for get in (_guid, _client):
        mine = get(state, unit)
        if mine and any(get(state, u) and get(state, u) != mine for u in others):
            return "another unit with a different machine id matches the entry"
    mine_d = {hi.split_name(p[1])[1] for p in own} - {""}
    for u in others:
        theirs = {hi.split_name(p[1])[1] for p in state.names if p[0] == u} - {""}
        if mine_d and theirs and not (mine_d & theirs):
            return "another unit in a different domain matches the entry"
    return None


def _entry_machines(state: hi.HostState, entry: dict) -> list:
    """The machines the examiner settled (confirmed, or started now) that the
    list entry already names (never the one the examiner's not-a-host names
    are kept under): an entry's name never becomes a second machine."""
    found = []
    for m in state.machines.values():
        if m.state not in (hi.CONFIRMED, hi.STARTED_NOW) or m.canonical.startswith(
            "unattributed:"
        ):
            continue  # not a host: the examiner's, never a list entry's
        names = {m.canonical, *(p[1] for p in m.pairs if not _not_a_host(state, p))}
        if any(
            list_matches(n, [entry]) for n in names
        ):  # never through a not-a-host name
            found.append(m)
    return found
