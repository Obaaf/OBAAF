"""The settings snapshot as a file: writing it, and reading one back without trusting it.

A snapshot may be committed to a repository and read by a later run, so anyone who can open a pull request
can put one in front of this code. A file is therefore checked before it is used: its size, that it is
strict JSON with no key given twice, how deeply it is nested, and its whole shape, down to the value of
every setting, against the JSON Schema. What the file says is still only what the file says.
"""

from __future__ import annotations

import json
from pathlib import Path

from obaaf.audit.github import plain, quoted
from obaaf.audit.settings import BY_KEY, FORMAT, SETTINGS
from obaaf.catalog import data_text

MAX_SNAPSHOT_BYTES = 20 * 1024 * 1024
MAX_DEPTH = 40
# The only settings that can fail to exist for a repository. Any other marked "not applicable" is a file
# saying that something was looked at when it was not.
MAY_NOT_APPLY = ("ruleset_bypass_actors", "environment_secrets", "organization_secrets", "hosted_runners",
                 "runner_groups")
# Settings added to the list after the format's first version, each with the slice that added it. A file an
# earlier version wrote has no entry for one of them, and is still read: ``load`` records the setting as not read
# (``not_recorded``), so that nothing built on the file can take "not in the file" for "nothing there". Any other
# setting must be present. The reader always writes every setting.
# Settings that exist only for a repository an organisation owns. The reader marks them as not applying exactly when
# the repository's owner is a user; a file that marks one so for any other repository (an organisation's, or one whose
# owner is not known) would have the rules read "the organisation has none" (the review of slice 2b.16).
ORGANISATION_ONLY = ("organization_secrets", "hosted_runners", "runner_groups")
ADDED_LATER = ("self_hosted_runners",   # flagship slice 2b.10
               "hosted_runners",        # flagship slice 2d.47
               "runner_groups")         # flagship slice 2b.16


class SnapshotError(ValueError):
    """A snapshot file cannot be used."""


class ReaderFault(RuntimeError):
    """The reader built something that is not a snapshot. A fault in obaaf, not in a file or an answer."""


def dumps(snapshot: dict) -> str:
    # ASCII only, so a committed snapshot cannot carry characters that display as something else in review.
    return json.dumps(snapshot, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def write(snapshot: dict, path: str | Path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(dumps(snapshot), encoding="utf-8")


def _no_duplicates(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            # With a key given twice, a reviewer reads the first and a parser keeps the last.
            raise ValueError(f"the key {plain(key, 60)!r} is given twice in one object")
        out[key] = value
    return out


def _no_constants(name: str):
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    # 1e999 is valid JSON and Python reads it as infinity, which no setting holds and json.dumps refuses.
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError("a number is too large")
    return value


def _too_deep(value, depth: int = 0) -> bool:
    if depth > MAX_DEPTH:
        return True
    if isinstance(value, dict):
        return any(_too_deep(v, depth + 1) for v in value.values())
    if isinstance(value, list):
        return any(_too_deep(v, depth + 1) for v in value)
    return False


def problems(snapshot: object) -> list[str]:
    """Why ``snapshot`` is not a usable snapshot of this version (empty when it is). Safe to print."""
    if not isinstance(snapshot, dict):
        return ["the file does not hold a JSON object"]
    if snapshot.get("format") != FORMAT:
        return [f"its format is {plain(snapshot.get('format'), 60)!r}; this version of obaaf reads {FORMAT!r}"]
    try:
        if _too_deep(snapshot):
            return [f"it is nested more than {MAX_DEPTH} levels deep"]
    except RecursionError:
        return [f"it is nested more than {MAX_DEPTH} levels deep"]
    known = [s.key for s in SETTINGS]
    settings = snapshot.get("settings")
    if isinstance(settings, dict):
        # Every setting this version knows must be present. A missing entry would read as "nothing to
        # report", which is exactly what a snapshot must never let "not read" turn into.
        missing = [key for key in known if key not in settings and key not in ADDED_LATER]
        extra = sorted(plain(key, 40) for key in settings if key not in known)
        if missing or extra:
            return (["no entry for: " + ", ".join(missing)] if missing else []) + (
                ["entries this version does not know: " + ", ".join(extra[:10])] if extra else [])
        wrong = [key for key in known if isinstance(settings.get(key), dict)
                 and settings[key].get("status") == "not_applicable" and key not in MAY_NOT_APPLY]
        if wrong:
            return ["marked as not applicable, which these settings cannot be: " + ", ".join(wrong)]
        repository = settings.get("repository")
        owner = (repository.get("value") or {}).get("owner_type") if isinstance(repository, dict) and \
            repository.get("status") == "read" and isinstance(repository.get("value"), dict) else None
        if owner != "User":
            wrong = [key for key in ORGANISATION_ONLY if isinstance(settings.get(key), dict)
                     and settings[key].get("status") == "not_applicable"]
            if wrong:
                return ["marked as not applicable, though these settings are absent only for a repository a user "
                        "owns, and this repository is not known to be one: " + ", ".join(wrong)]
    found = []
    for err in sorted(_validator().iter_errors(snapshot), key=lambda e: [str(p) for p in e.absolute_path]):
        where = "/".join(plain(p, 40) for p in err.absolute_path) or "(root)"
        # The validator's own message quotes the offending value; say where and which rule instead.
        found.append(f"{where}: does not match the snapshot format ({plain(err.validator, 30)})")
        if len(found) == 20:
            break
    if not found:
        found = [f"settings/{key}/value: {why}" for key, why in sorted(repeated(snapshot).items())]
    if not found:
        found = groups_out_of_place(snapshot)
    return found


def groups_out_of_place(snapshot: dict) -> list[str]:
    """The organisation's runner groups a file lists that the reader would never keep (flagship slice 2b.16, its
    review): a group that cannot reach the repository, by :func:`settings.group_reaches`, which the report would list
    as one that may; and `this_repository` on a group whose visibility is not `selected`, which says nothing GitHub
    said. ``snapshot`` must already match the schema."""
    from obaaf.audit.settings import group_reaches

    entry = snapshot["settings"].get("runner_groups") or {}
    if entry.get("status") not in ("read", "partial"):
        return []
    repository = snapshot["settings"]["repository"]
    visibility = repository["value"].get("visibility") if repository.get("status") == "read" else None
    named = {str(p.get("key")) for p in entry.get("problems") or [] if isinstance(p, dict)}
    out = []
    for group in entry.get("value") or []:
        name = quoted(group["name"], 60)
        if (group.get("runners") is None or ("this_repository" in group and group["this_repository"] is None)) \
                and group["name"] not in named:
            # The reader writes a null only beside a problem keyed by the group's name, and so marks the setting as
            # read in part; without one, `--fail-on-unread` would pass a part not read (the second review).
            out.append(f"settings/runner_groups/value: the group {name} holds a part as not read (null), and no "
                       "problem names it")
        elif "this_repository" in group and group["visibility"] != "selected":
            out.append(f"settings/runner_groups/value: the group {name} says whether it lists this repository, "
                       "which only a group whose visibility is selected does")
        elif group_reaches(group, visibility) is False:
            out.append(f"settings/runner_groups/value: the group {name} cannot reach this repository, and only groups "
                       "that may are listed")
    return out[:5]


def repeated(snapshot: dict) -> dict[str, str]:
    """The settings whose value names one thing twice (two runners with one name, a ruleset id given twice, a secret's
    name listed twice), each with why; ``snapshot`` must already match the schema. A reviewer reads one entry where a
    rule would count two, so a file read for the rules is refused, as drift refused one (flagship slice 2b.11, #470
    item 3). Things are told apart as drift tells them apart (its ``SHAPES``), in exactly the same spelling: names
    that differ only in letter case are two. An id is compared as a number, so ``5`` and ``5.0``, which the schema
    both takes as an integer, are one id given twice, and ``5.0`` alone is not refused here."""
    from obaaf.audit.drift import SHAPES  # imported here: drift is not needed to write a file

    out: dict[str, str] = {}
    for key, entry in snapshot["settings"].items():
        if entry.get("status") not in ("read", "partial"):
            continue
        shape, value, title = SHAPES[key], entry.get("value"), BY_KEY[key].title
        if shape[0] == "names":
            lists = [(None, value)]
        elif key == "environment_secrets" and isinstance(value, dict):
            lists = sorted(value.items())          # each environment's names (a map, so no environment twice)
        elif shape[0] == "list":
            lists = None
        else:
            continue
        if lists is not None:
            for owner, names in lists:
                twice = _first_twice(n for n in (names or []) if isinstance(n, str))
                if twice is not None:
                    where = f" for the environment {quoted(owner, 60)}" if owner is not None else ""
                    out[key] = f"{title}: the name {quoted(twice, 60)} is listed twice{where}"
                    break
            continue
        field = shape[1]
        idents = []
        for item in value or []:
            ident = item.get(field) if isinstance(item, dict) else None
            if isinstance(ident, float) and ident.is_integer():
                ident = int(ident)
            if isinstance(ident, (str, int)) and not isinstance(ident, bool):
                idents.append(ident)
        twice = _first_twice(idents)
        if twice is not None:
            out[key] = f"{title}: two entries have the {field} {quoted(str(twice), 60)}"
        elif key == "runner_groups":
            # A group's runners are told apart by name too, as the reader and drift tell them apart (slice 2b.16).
            for item in value or []:
                runners = item.get("runners") if isinstance(item, dict) else None
                twice = _first_twice(r["name"] for r in runners or []
                                     if isinstance(r, dict) and isinstance(r.get("name"), str))
                if twice is not None:
                    out[key] = (f"{title}: two runners in the group {quoted(str(item.get('name')), 60)} have the "
                                f"name {quoted(twice, 60)}")
                    break
    return out


def _first_twice(items):
    seen = set()
    for item in items:
        if item in seen:
            return item
        seen.add(item)
    return None


def _validator():
    import jsonschema  # imported lazily, like the record commands do

    return jsonschema.Draft202012Validator(json.loads(data_text("schemas/settings-snapshot.schema.json")))


def settle(snapshot: dict) -> dict:
    """Make a snapshot the reader has just built fit the format, or raise.

    The reader checks the shape of GitHub's answers and the schema checks the shape of a snapshot; the two
    were written separately and once disagreed (a wait of two million minutes was read, written and then
    refused when the file was read back). So every snapshot is checked before anyone gets it. A setting
    whose value the schema refuses is recorded as not read: the answer behind it was outside what this
    version understands, and that must not be written down as known. Anything else the schema refuses is
    a fault in the reader and is raised."""
    refused: dict[str, str] = {}
    for err in _validator().iter_errors(snapshot):
        path = list(err.absolute_path)
        if len(path) < 3 or path[0] != "settings" or path[1] not in BY_KEY or path[2] != "value":
            raise ReaderFault("the reader built a snapshot that is not in the snapshot format")
        where = "/".join(plain(part, 40) for part in path[3:]) or "the value"
        refused.setdefault(path[1], f"{where} ({plain(err.validator, 30)})")
    for key, where in sorted(refused.items()):
        snapshot["settings"][key] = {
            "status": "unread", "reason_code": "unexpected", "needs": BY_KEY[key].needs,
            "reason": f"the answer held a value outside what the snapshot format allows: {where}"}
    for key, why in sorted(repeated(snapshot).items()):
        snapshot["settings"][key] = {
            "status": "unread", "reason_code": "unexpected", "needs": BY_KEY[key].needs,
            "reason": f"the answer named one thing twice: {why}"}
    found = problems(snapshot)
    if found:
        raise ReaderFault("the reader built a snapshot that is not in the snapshot format: " + "; ".join(found[:3]))
    return snapshot


def load(path: str | Path) -> dict:
    source = Path(path)
    try:
        with open(source, "rb") as handle:
            raw = handle.read(MAX_SNAPSHOT_BYTES + 1)
    except OSError as exc:
        raise SnapshotError(f"cannot read the snapshot: {exc.strerror or type(exc).__name__}") from exc
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise SnapshotError("the file is larger than 20 MB; that is not a settings snapshot")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constants,
                          parse_float=_finite)
    except (ValueError, RecursionError) as exc:
        detail = plain(exc, 120) if isinstance(exc, ValueError) and not isinstance(exc, UnicodeError) else (
            "it is not UTF-8 text" if isinstance(exc, UnicodeError) else "it is nested too deeply")
        raise SnapshotError(f"the file is not a usable JSON document ({detail})") from exc
    found = problems(data)
    if found:
        raise SnapshotError("the file is not a usable settings snapshot: " + "; ".join(found[:5]))
    return with_added_settings(data)


def with_added_settings(data: dict) -> dict:
    """``data`` with every setting of :data:`ADDED_LATER` it lacks recorded as not read, in the order of
    :data:`SETTINGS`. The file was written by a version that did not read it."""
    if all(key in data["settings"] for key in ADDED_LATER):
        return data
    from obaaf.audit.settings import REASONS

    settings = data["settings"]
    data["settings"] = {s.key: settings[s.key] if s.key in settings else {
        "status": "unread", "reason_code": "not_recorded", "reason": REASONS["not_recorded"], "needs": s.needs}
        for s in SETTINGS}
    return data
