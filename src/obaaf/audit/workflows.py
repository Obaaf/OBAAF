"""What a repository's workflow files use and assume, for the settings rules.

A settings rule compares a setting with something a workflow depends on: the environment a job names, the
events that start a workflow, the name a job reports as a check, the secrets a job reads. This module reads
those from the workflow files in a clone, with the parser `obaaf check` uses, and returns them as plain
data. It reads files and nothing else: no network, and no setting.

Nothing here judges. What could not be read is recorded as such (a file that does not parse, a job whose
check name is computed), so that a rule can answer "cannot tell" where the workflows did not say.
"""

from __future__ import annotations

import itertools
import re
from pathlib import Path

from obaaf import yamlutil
from obaaf.checker import expr as expr_mod
from obaaf.checker import workflow as wf_mod

FORMAT = "obaaf-workflow-usage/v0.1"
MAX_WORKFLOW_BYTES = 2 * 1024 * 1024
# The events that put a check on a pull request's head commit. pull_request_target runs on the base branch's
# latest commit (GitHub's changelog of 2025-11-07), so its checks are not counted as the pull request's
# (flagship slice 2d.2g): PULL_REQUEST_EVENTS is still what starts a job for a pull request.
PULL_REQUEST_EVENTS = ("pull_request", "pull_request_target")
HEAD_COMMIT_EVENTS = ("pull_request",)
# Which commit the other events run on, from GitHub's page "Events that trigger workflows" (its GITHUB_SHA column,
# read on 2026-11-30; flagship slice 2b.15, issue #209 item 7):
# - pull_request_review and pull_request_review_comment: "Last merge commit on the GITHUB_REF branch", with the
#   pull request's merge branch as GITHUB_REF, as for pull_request. They run when a review is submitted, edited or
#   dismissed, or a review comment is made, and not whenever a pull request is opened or updated.
# - these: "Last commit on default branch" (merge_group: "SHA of the merge group", whose runs are the merge queue's,
#   and the checker's stand-in for a workflow_run after trusted events). They are taken as never running on a pull
#   request's commit; a pull request whose head is the default branch's latest commit is a stated limit (D-179).
# - workflow_call: "Same as the caller workflow"; a called job reports under its caller's name, not its own.
# - any other event (deployment and deployment_status: "Commit to be deployed"; release: "Last commit in the tagged
#   release"; registry_package: "Commit of the published package"; create: "Last commit on the created branch or
#   tag"; and any other name the page does not list: commit_comment, the project events, a misspelling in lower-case
#   letters): a commit something else names, which may be a pull request's head. A name that is not a lower-case
#   letter followed by lower-case letters and underscores makes the checker report a problem with its file, whose
#   jobs are then never counted as reporting.
REVIEW_EVENTS = ("pull_request_review", "pull_request_review_comment")
DEFAULT_BRANCH_EVENTS = frozenset({
    "branch_protection_rule", "check_run", "check_suite", "delete", "discussion", "discussion_comment", "fork",
    "gollum", "image_version", "issue_comment", "issues", "label", "merge_group", "milestone", "page_build",
    "public", "repository_dispatch", "schedule", "status", "watch", "workflow_run", wf_mod.TRUSTED_WORKFLOW_RUN,
})
# A whole number as YAML 1.1 (this reader) and YAML 1.2 (GitHub's) both write it, with the same value.
PLAIN_INT_RE = re.compile(r"-?(?:0|[1-9][0-9]*)")


def not_read(reason: str) -> dict:
    """The usage of a repository whose workflow files were not read, with the reason."""
    return {"format": FORMAT, "read": False, "reason": reason, "root": "", "files": [], "config": None,
            "config_error": ""}


def _filters(config) -> dict:
    """The filters on one event. A filter that is present is recorded even when it is empty or not a
    list: what it lets through is then not something this module claims to know."""
    config = config if isinstance(config, dict) else {}

    def listed(key: str):
        value = config.get(key)
        if value is None:
            return None
        if isinstance(value, str):
            return [value]
        return [str(v) for v in value] if isinstance(value, list) else []

    def plain(key: str):
        """The filter as written, when it is absent, one text or a list of texts; otherwise ValueError (a filter
        written with no value is not taken for an absent one: the review of slice 2b.15)."""
        if key not in config:
            return None
        value = config[key]
        if isinstance(value, str):
            return (value,)
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return tuple(value)
        raise ValueError(key)

    try:
        types = plain("types")
        # What decides which pull requests the event lets through once its branch filters have: its path filters,
        # in their order (a `!` entry depends on it), and its activity types. None when one is not plain text, so
        # that it is never taken for another event's (flagship slice 2b.15, issue #209 item 6).
        shape = (plain("paths"), plain("paths-ignore"), None if types is None else frozenset(types))
    except ValueError:
        shape = None
    return {"paths": "paths" in config or "paths-ignore" in config,
            "branches": listed("branches"), "branches_ignore": listed("branches-ignore"),
            "tags": "tags" in config or "tags-ignore" in config,
            # The activity types the event is limited to (opened, labeled, closed ...), when it is.
            "types": listed("types"),
            "shape": shape}


MAX_MATRIX_NAMES = 256


def _node(node, key):
    """The value of ``key`` in a composed YAML mapping, or None."""
    if isinstance(node, yamlutil.yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yamlutil.yaml.ScalarNode) and k.value == key:
                return v
    return None


def _job_node(job: wf_mod.Job):
    """The job's composed mapping, or None when it cannot be found (a merge key, a key not written as text).
    The jobs' nodes are listed once per workflow, so asking for every job costs one walk of the file."""
    nodes = job.workflow.__dict__.get("_audit_job_nodes")
    if nodes is None:
        jobs = _node(job.workflow.composed(), "jobs")
        nodes = {}
        if isinstance(jobs, yamlutil.yaml.MappingNode):
            for k, v in jobs.value:
                if isinstance(k, yamlutil.yaml.ScalarNode):
                    nodes.setdefault(k.value, v)
        job.workflow.__dict__["_audit_job_nodes"] = nodes
    return nodes.get(job.id)


def _same_in_both(value, node) -> bool:
    """Whether a value reads the same to this checker's YAML reader (1.1) and to GitHub's (1.2), judged from
    its source (flagship slice 2d.2g): text that YAML 1.2 reads as a number, true, false or null (`08`,
    `0o10`), and a whole number written another way than plainly (`012` is 10 here and 12 to GitHub, `12:30`
    is 750 here and text to GitHub), are not. A value whose source was not found is not either."""
    if not isinstance(node, yamlutil.yaml.ScalarNode):
        return False
    if isinstance(value, str):
        return node.style is not None or not wf_mod._YAML12_SCALAR_RE.fullmatch(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return node.style is None and bool(PLAIN_INT_RE.fullmatch(node.value))
    return False


def _matrix_values(strategy, matrix_node=None) -> list[str] | None:
    """The bracketed part of each check a matrix job reports ("3.13", "linux, 3.13"), when the matrix
    is written out: lists of text or whole numbers and nothing else, each written so that GitHub's YAML
    reader reads it as this one does. None when it is not, and then the names are not guessed: `include`,
    `exclude`, an expression, or a value GitHub prints in a way of its own (a decimal, true or false, a
    mapping)."""
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    if not isinstance(matrix, dict) or not matrix or "include" in matrix or "exclude" in matrix:
        return None
    axes = []
    for key, values in matrix.items():
        if not isinstance(key, str) or not isinstance(values, list) or not values:
            return None
        if not all(isinstance(v, (str, int)) and not isinstance(v, bool) and "${{" not in str(v) for v in values):
            return None
        written = _node(matrix_node, key)
        if not isinstance(written, yamlutil.yaml.SequenceNode) or len(written.value) != len(values) or not all(
                _same_in_both(v, n) for v, n in zip(values, written.value)):
            return None
        axes.append([str(v) for v in values])
    total = 1
    for axis in axes:
        total *= len(axis)
    if total > MAX_MATRIX_NAMES:
        return None
    return [", ".join(combo) for combo in itertools.product(*axes)]


def _check_name(job: wf_mod.Job) -> dict:
    """The names the job reports as checks. GitHub uses the job's `name`, or its id; a matrix adds the
    values in brackets, and a job that calls a reusable workflow reports `name / job in that workflow`.

    ``names`` is the whole list when it can be written out, and None when it cannot (a computed name, a
    matrix that is not written out, a called workflow that was not read). A job that calls a workflow in
    this repository gets its names once every file has been read (see ``_resolve_calls``)."""
    name = job.name
    strategy = job.raw.get("strategy")
    has_matrix = isinstance(strategy, str) or (isinstance(strategy, dict) and strategy.get("matrix") is not None)
    written = job.raw.get("name")
    node = _job_node(job)
    if "${{" in name:
        return {"kind": "computed", "name": None, "matrix": has_matrix, "names": None}
    # A `name` that is not text (`name: 0` makes this reader fall back to the id), or text that GitHub's
    # YAML reader may read as something else, is not a name the audit can vouch for (slice 2d.2g).
    if written is not None and (not isinstance(written, str) or not _same_in_both(written, _node(node, "name"))):
        return {"kind": "computed", "name": None, "matrix": has_matrix, "names": None}
    values = _matrix_values(strategy, _node(_node(node, "strategy"), "matrix")) if has_matrix else None
    own = [name] if not has_matrix else None if values is None else [f"{name} ({v})" for v in values]
    if job.reusable:
        return {"kind": "calls", "name": name, "matrix": has_matrix, "names": None, "prefixes": own}
    return {"kind": "matrix" if has_matrix else "static", "name": name, "matrix": has_matrix, "names": own}


def _environment(job: wf_mod.Job):
    """None, {"name": ...} or {"computed": True}. A name GitHub would compute is not guessed, and neither is
    one written as a number or true or false, in either form (`environment: 010` or `environment: {name:
    010}`), whose text this reader and GitHub's may not agree on (flagship slice 2d.2g): the checker's own
    reading of the environment decides."""
    raw = job.raw.get("environment")
    if raw is None or raw == "" or raw == {}:
        return None
    kind, written = job.environment_reading
    return {"name": written} if kind == "literal" else {"computed": True}


def _permissions(job: wf_mod.Job) -> dict:
    """What the job's token may do, where the workflow says. Not declared means the repository's default
    applies, which is a setting; the two answers are then None."""
    found = job.permissions
    if found is None:
        return {"declared": False, "pull_requests_write": None, "writes_checks": None}
    return {"declared": True, "pull_requests_write": found.level("pull-requests") == "write",
            # A token that can write checks or statuses can report a check under any name.
            "writes_checks": "write" in (found.level("checks"), found.level("statuses"))}


def _actions(job: wf_mod.Job) -> tuple[int, list[str], list[str], list[str], list[str]]:
    """How many of the job's steps use an action from another repository, which of those are not pinned to
    a full commit, every such reference as written (for the list of selected actions, issue #182), the local
    actions and container images its steps use, as written (slice 2b.7: their own steps, and whether the list
    covers an image, are not read), and the references, as written, of which GitHub's requirement that actions be
    pinned to a commit may or may not refuse the file (flagship slice 2b.12, #209 items 1 to 3).

    A reference is placed as written with space round it trimmed: GitHub either trims it or refuses it (the file
    then may not run, `_respelled`, #209 item 2). So one that is not pinned once trimmed is refused under the
    requirement either way, and one that is pinned once trimmed but written with space round it may or may not
    be. `docker://` in any letter case is an image, as the checker reads it (slice 2d.2f); whether GitHub reads
    `Docker://` as an image, and whether its pinning requirement covers images at all, written in lower case or
    not, with a digest or not, were not established (#209 items 1 and 3): an image is never taken to pass the
    requirement or to fail it. A local action written with space round it is in the same doubt as a pin written
    so: trimmed it passes, and untrimmed the value may be refused. A value that is only space is read as an action
    that is not pinned, as before. Only the job's steps are read here; the reusable workflow a
    job calls is not."""
    used, loose, remote, other, images = 0, [], [], [], []
    for step in job.steps:
        uses = step.uses
        read = uses.strip() if uses else uses
        # `./path` and `$/path` are actions in this repository (flagship slice 2d.2g: `$/` was taken for a
        # remote action that is not pinned).
        image = bool(read) and read.lower().startswith("docker://")
        if read and (wf_mod.is_local_reference(read) or image):
            other.append(uses)
            if image or read != uses:
                images.append(uses)
            continue
        if "uses" in step.raw and not uses:
            other.append("''")      # an empty `uses`, which names nothing the setting can be matched against
        if not uses:
            continue
        if not read:                # only space: an action that is not pinned, as before slice 2b.12
            used += 1
            remote.append(uses)
            loose.append(uses)
            continue
        used += 1
        remote.append(uses)
        ref = read.split("@", 1)[1] if "@" in read else ""
        # A pin is 40 lower-case hex digits and nothing else, as the checker reads one (slice 2d.2f): a
        # 64-digit ref can only be a tag or a branch, and the old pattern's `$` took a trailing line break.
        if not wf_mod.COMMIT_SHA_RE.fullmatch(ref):
            loose.append(uses)
        elif read != uses:
            images.append(uses)     # pinned once trimmed; whether GitHub trims it was not established
    return used, sorted(set(loose)), sorted(set(remote)), sorted(set(other)), sorted(set(images))


def _numbered_steps(job: wf_mod.Job):
    """Each step of the job with its number as the checker gives it in its problems (`_add_steps`): the steps as
    written, from 1, entries that are not mappings counted, and every step inside a `parallel` group with its
    group's number (the review of slice 2b.13: the flattened list numbered them otherwise, so a reason named
    another step than the checker's problem about the same value). Each comes with its `uses` as the checker's
    `Step.uses` gives it: text, or None."""
    steps = job.raw.get("steps")
    for number, raw in enumerate(steps if isinstance(steps, list) else (), 1):
        if not isinstance(raw, dict):
            continue
        inner = raw.get("parallel") if "parallel" in raw else None
        for one in ([sub for sub in inner if isinstance(sub, dict)] if isinstance(inner, list) else
                    [] if "parallel" in raw else [raw]):
            value = one.get("uses")
            yield number, one, (wf_mod.as_text(value) if value is not None else None)


def _respelled(workflow) -> list[str]:
    """Why GitHub may refuse the file because of how a `uses` is written (flagship slice 2b.12, #209 item 2): with
    space or a line break at its start, and the other forms the checker cannot place (`respelled_reference`,
    flagship slice 2d.15), which the checker reports as an error of the file. Whether GitHub trims such a value
    or refuses the file was not established, so the file may not run, whatever the settings.

    A step whose `uses` is empty or null names no action (issue #475 item 3: it was read as a file that runs). What
    GitHub does with it was not read, so it is a doubt of the file, as an empty `uses` on a job is (_odd_job_ids)."""
    doubts = []
    for job in workflow.jobs.values():
        shown = wf_mod.one_line(repr(str(job.id)), 80)
        steps = list(_numbered_steps(job))
        for n, raw, _ in steps:
            if "uses" in raw and raw.get("uses") in (None, ""):
                doubts.append(f"step {n} of the job {shown} has an empty uses, which names no action, and whether "
                              "GitHub refuses the file is not established")
        for where, uses in ([(f"the job {shown}", job.reusable)]
                            + [(f"step {n} of the job {shown}", uses) for n, _, uses in steps]):
            why = wf_mod.respelled_reference(uses) if isinstance(uses, str) else None
            if not why and isinstance(uses, str) and uses != uses.rstrip():
                # Read past by the checker, whose question is which action it is; here it is whether GitHub runs
                # the file (a block scalar's last line break is one).
                why = "space or a line break at its end"
            if why:
                doubts.append(f"{where} has uses written as {wf_mod.one_line(repr(uses), 120)}, with {why}, and "
                              "whether GitHub reads it or refuses the file is not established")
    return list(dict.fromkeys(doubts))


# Where the checker's problem about a `uses` it cannot place begins its own words (`respelled_problem`).
RESPELLED_AT = " has uses written as '"


def _restated(workflow) -> list[str]:
    """The checker's problems with the file that a doubt of `_respelled` says again (issue #475 item 2): a `uses`
    the checker cannot place is both its problem, which every job of the file carries as a doubt, and the doubt
    that GitHub may refuse the file, so OBAAF-SET-011 listed it twice. Each is found by the end the checker gives
    it (`respelled_problem`, for the value as written), looked up after each place its words may begin, so the cost
    is the length of the problems, and kept as `_file` keeps a problem. Only the message of OBAAF-SET-011 leaves
    these out, and only beside the doubts of `may_refuse`, so no answer turns on the match."""
    ends = set()
    for job in workflow.jobs.values():
        ends.add(wf_mod.respelled_problem(job.raw.get("uses"), "workflow it calls"))
        ends.update(wf_mod.respelled_problem(raw.get("uses"), "action it runs") for _, raw, _ in _numbered_steps(job))
    ends.discard(None)
    if not ends:
        return []
    found = []
    for problem in workflow.problems:
        at = problem.find(RESPELLED_AT)
        while at != -1:
            if problem[at + 1:] in ends:
                found.append(wf_mod.one_line(problem, 200))
                break
            at = problem.find(RESPELLED_AT, at + 1)
    return found


def _runner(job: wf_mod.Job) -> str:
    kind = job.runner_kind
    if kind == "self-hosted":
        sets = job.runner_label_sets() or [job.runs_on]
        # Space round a label is trimmed here (flagship slice 2d.15, its fifth review pass): a label resolved from
        # `" ${{ matrix.r }}"` keeps the space, and `" self-hosted"` is a self-hosted runner, which fails closed.
        if not any(label.strip().lower() == "self-hosted" for labels in sets for label in labels):
            return "unknown"
    return kind


def _plain_secret(value) -> str | None:
    """The secret a value passes when it is exactly ``${{ secrets.NAME }}`` or ``${{ secrets['NAME'] }}``, with
    nothing round the expression and nothing else in it, in upper case; None for anything else (text round it,
    ``||``, a function, a computed index, GITHUB_TOKEN). GitHub's page on reusing workflows documents what a
    called job that declares an environment gets only for a secret passed this way (flagship slice 2b.9)."""
    if not isinstance(value, str) or not (value.startswith(expr_mod.OPEN) and value.endswith(expr_mod.CLOSE)):
        return None
    try:
        found = expr_mod.bodies(value)
    except expr_mod.TooComplex:
        return None
    if len(found) != 1 or len(expr_mod.OPEN) + len(found[0]) + len(expr_mod.CLOSE) != len(value):
        return None
    toks = expr_mod.tokens(found[0])
    kinds = [kind for kind, _ in toks]
    if kinds == ["id", "op", "id"] and toks[1][1] == ".":
        name = toks[2][1]
    elif kinds == ["id", "op", "str", "op"] and (toks[1][1], toks[3][1]) == ("[", "]"):
        name = toks[2][1]
    else:
        return None
    if toks[0][1].lower() != "secrets" or not expr_mod.secret_refs(found[0]) == {name}:
        return None
    return None if name.upper() == "GITHUB_TOKEN" else name.upper()


def _passed_by_name(passed) -> tuple[dict, bool]:
    """What a calling job's ``secrets:`` mapping passes, by the name the called workflow reads it under (upper
    case, as GitHub compares secret names): for each, the secret it plainly passes (`plain`, see _plain_secret)
    and every secret its value reads (`reads`, `all` for one that can read any). Two keys that differ only in
    letter case are kept as one entry marked `ambiguous`, with what both read, because which of them GitHub
    takes is not established (the review of slice 2b.9: the answer depended on their order). The second
    value is True when the mapping holds a key this reader does not take as a plain name (not text, empty,
    or with space round it), or ``secrets:`` is neither a mapping nor exactly ``inherit`` (the checker reads
    any other text as inherit, the widest reading; GitHub's syntax has only ``inherit``): what such a key
    passes, and under which name, is not known."""
    keys: dict = {}
    if passed is None:
        return keys, False
    if isinstance(passed, str):
        return keys, passed != "inherit"
    if not isinstance(passed, dict):
        return keys, True
    odd = False
    for key, value in passed.items():
        if not isinstance(key, str) or not key or key != key.strip():
            odd = True
            continue
        reads = wf_mod.secret_names(value)
        entry = {"plain": _plain_secret(value), "reads": sorted({n.upper() for n in reads if not n.startswith("*")}),
                 "all": expr_mod.ALL in reads}
        earlier = keys.get(key.upper())
        if earlier is not None:
            entry = {"plain": None, "reads": sorted(set(earlier["reads"]) | set(entry["reads"])),
                     "all": earlier["all"] or entry["all"], "ambiguous": True}
        keys[key.upper()] = entry
    return keys, odd


def _call_secrets(workflow) -> dict:
    """The secrets a reusable workflow declares under ``on.workflow_call.secrets``, upper case, each with
    whether it is marked required: True only for the literal ``required: true``, False for ``false`` or no
    ``required``, None for anything else (`names`); and whether that list was read whole (`whole`: False
    when ``secrets`` is there but is not a mapping, or has a name that is not plain text, with space round
    it, or given twice in two letter cases). GitHub's page on reusing workflows: "To make the workflow run fail
    instead, set `required: true` for the secret in `on.workflow_call.secrets`" (slice 2b.9)."""
    config = workflow.triggers.get("workflow_call")
    declared = config.get("secrets") if isinstance(config, dict) else None
    if declared is None:
        return {"names": {}, "whole": True}
    if not isinstance(declared, dict):
        return {"names": {}, "whole": False}
    names: dict = {}
    whole = True
    for name, spec in declared.items():
        if not isinstance(name, str) or not name or name != name.strip():
            whole = False
            continue
        required = spec.get("required", False) if isinstance(spec, dict) else (False if spec is None else None)
        required = required if isinstance(required, bool) else None
        if name.upper() in names:
            whole, required = False, None       # two spellings of one name: which GitHub takes is not established
        names[name.upper()] = required
    return {"names": names, "whole": whole}


def _job(job: wf_mod.Job) -> dict:
    names = job.secret_names()
    passed = job.raw.get("secrets") if job.reusable else None
    # A caller can also hand a secret over as an input, under `with:`.
    given = wf_mod.secret_names(job.raw.get("with")) if job.reusable else set()
    handed = (wf_mod.secret_names(passed) | given) if job.reusable else set()
    keys, odd = _passed_by_name(passed) if job.reusable else ({}, False)
    used, loose, remote, unread_actions, images = _actions(job)
    return {
        "id": job.id, "line": job.line, "check": _check_name(job),
        "environment": _environment(job),
        "triggers": sorted(job.triggers()),
        "called_from": [],          # events of the jobs that call this job's workflow (see _resolve_calls)
        "secrets": sorted(n for n in names if not n.startswith("*")),
        "all_secrets": expr_mod.ALL in names,
        "calls": job.reusable,
        "passes": None if not job.reusable else {
            "inherit": isinstance(passed, str) and bool(passed.strip()),
            "names": sorted(n for n in handed if not n.startswith("*")),
            "all": expr_mod.ALL in handed,
            # By the name the called workflow reads (slice 2b.9), and what is handed over as an input instead.
            "keys": keys, "odd_keys": odd,
            "inputs": sorted(n for n in given if not n.startswith("*")), "inputs_all": expr_mod.ALL in given},
        "permissions": _permissions(job),
        # Only the literal `true` counts: a job whose result GitHub always reports as a success.
        "advisory": job.raw.get("continue-on-error") is True,
        # Whether GitHub may read the job's file otherwise than this module does (set in read()): its
        # checks are then never counted as reported (flagship slice 2d.2g).
        "doubt": [],
        # github-hosted, self-hosted, or unknown (a label of the repository's own, an expression, a runner
        # group alone: a group can hold larger GitHub-hosted runners).
        "runner": None if job.reusable else _runner(job),
        "actions": used,
        "unpinned": loose,
        "remote_actions": remote,
        # Local actions and container images, whose steps or coverage by a list of allowed actions are not read.
        "unread_actions": unread_actions,
        # Container images, in any letter case, and references pinned only once the space round them is trimmed:
        # whether the pinning requirement refuses them is not established (flagship slice 2b.12).
        "pin_unsure": images,
    }


def _file(path: str, text: str) -> dict:
    workflow = wf_mod.parse(path, text)
    if workflow.error:
        return {"path": path, "error": wf_mod.one_line(workflow.error, 200), "problems": [], "triggers": {},
                "jobs": []}
    refused = _refused(workflow)
    if refused:
        # GitHub refuses the whole file, so none of its jobs runs: reading the others as if they did would
        # count checks that never report.
        return {"path": path, "error": wf_mod.one_line(f"{refused}, and GitHub refuses such a file", 200),
                "problems": [], "triggers": {}, "jobs": [],
                # Read, and known to run nothing (flagship slice 2b.14: OBAAF-SET-007 does not weigh it as a file
                # whose jobs may report a check).
                "refused": True}
    triggers = {event: _filters(config) for event, config in workflow.triggers.items()}
    call_secrets = _call_secrets(workflow)
    problems = [wf_mod.one_line(p, 200) for p in workflow.problems]
    if workflow.has_merge_key and not any("merge key" in p for p in problems):
        problems.append("uses a YAML merge key (<<), which this reader merges and a YAML 1.2 reader does not")
    # Every problem but those about the names of a step's inputs makes the file one GitHub may read otherwise or
    # refuse (the second review of slice 2d.2g: a step that is text, or has neither run nor uses, a job whose
    # uses is not text, are refused by GitHub, and a list of words to include missed them).
    doubt = [p for p in problems if not HARMLESS_PROBLEM_RE.match(p)]
    return {"path": path, "error": None, "problems": problems, "doubt": doubt,
            # Why GitHub may refuse the file, which it otherwise reads as the audit does (slice 2b.7): its jobs
            # are never counted as reporting a check, but what their triggers say still counts.
            "may_refuse": _odd_job_ids(workflow) + _respelled(workflow),
            # Its problems that a doubt above says again, for OBAAF-SET-011 to list once (issue #475 item 2).
            "restated": _restated(workflow),
            # The secrets it declares for its callers, and whether each is required (slice 2b.9).
            "call_secrets": call_secrets,
            "triggers": triggers, "jobs": [_job(job) for job in workflow.jobs.values()]}


# The checker's problems with a file that are about which input an action gets, not about whether GitHub runs
# the file or which jobs and names it has. Every other problem makes the file doubtful.
# Matched on the problem's whole shape, never on a phrase alone, because other problems quote what the author
# wrote (the third review of slice 2d.2g: `on: [pull_request, 'gives the same input twice']`). GitHub's job ids
# hold only letters, digits, `_` and `-`.
HARMLESS_PROBLEM_RE = re.compile(r"job '[A-Za-z0-9_-]+', step \d+ (?:has an input name with a letter outside ASCII "
                                 r"\(|gives the same input twice under two spellings \()")
# Filters that GitHub's workflow syntax says cannot be used together on one event.
EXCLUSIVE_FILTERS = (("branches", "branches-ignore"), ("tags", "tags-ignore"), ("paths", "paths-ignore"))
# A job id as GitHub's workflow syntax gives its form: it "must start with a letter or _ and contain only
# alphanumeric characters, -, or _" (issue #182; see _bad_job_id). Written from the reference as the author
# knew it on 2026-11-17; the page could not be read from the session that wrote this. Only ASCII is judged:
# whether GitHub's "alphanumeric" takes a letter or digit outside ASCII is not established (_odd_job_ids).
# GitHub's message for an id it refuses, as the author knew it, adds that an id "must be less than 100
# characters"; not read from a primary page this session, so a longer id is a doubt, not a refusal.
JOB_ID_DOUBTFUL_LENGTH = 100


def _bad_job_id(job_id: str) -> bool:
    """Whether a job id written as text breaks GitHub's form in a way that holds whatever "alphanumeric"
    means outside ASCII: an ASCII character other than a letter, a digit, `_` or `-` anywhere, or an ASCII
    digit or `-` first."""
    if not job_id:
        return True
    if job_id[0].isascii() and not (job_id[0].isalpha() or job_id[0] == "_"):
        return True
    return any(c.isascii() and not (c.isalnum() or c in "_-") for c in job_id)


def _odd_job_ids(workflow) -> list[str]:
    """Why GitHub may refuse the file where its rules as known here do not settle it: a job id with a
    character outside ASCII, or of 100 characters or more; a job whose `uses` is empty (the third review of
    slice 2b.7: `lint: {uses: ''}` was read as a job that reports `lint`)."""
    raw_jobs = workflow.raw.get("jobs")
    doubts = []
    for job_id, value in raw_jobs.items() if isinstance(raw_jobs, dict) else ():
        if isinstance(value, dict) and "uses" in value and not value.get("uses"):
            doubts.append(f"the job {wf_mod.one_line(repr(str(job_id)), 80)} has an empty uses, which names no "
                          "workflow to call")
        if not isinstance(job_id, str) or _bad_job_id(job_id):
            continue        # not text: the checker's own problem; a bad id: refused (_refused)
        shown = wf_mod.one_line(repr(job_id), 80)
        if not job_id.isascii():
            doubts.append(f"the job id {shown} has a character outside ASCII, and whether GitHub accepts such an "
                          "id is not established")
        elif len(job_id) >= JOB_ID_DOUBTFUL_LENGTH:
            doubts.append(f"the job id {shown} is {len(job_id)} characters long, and whether GitHub accepts an id "
                          f"of {JOB_ID_DOUBTFUL_LENGTH} or more is not established")
    return doubts


def _refused(workflow) -> str:
    """Why GitHub would refuse the file, for the ways this module knows of; empty when it knows none. It
    knows few: what it does not know is read as a file that runs."""
    raw_jobs = workflow.raw.get("jobs")
    if isinstance(raw_jobs, dict):
        for job_id in raw_jobs:
            # Checked for every job before anything else: an id outside GitHub's form is also how a problem's
            # text could imitate one HARMLESS_PROBLEM_RE lets through (issue #182), since the checker's
            # problems quote the id as written.
            if isinstance(job_id, str) and _bad_job_id(job_id):
                return (f"the job id {wf_mod.one_line(repr(job_id), 40)} is not in GitHub's form for one (a letter "
                        "or _, then letters, digits, _ or -)")
        for job_id, value in raw_jobs.items():
            if not isinstance(value, dict):
                return f"job {str(job_id)!r} is not a mapping"
            if "runs-on" not in value and "uses" not in value:
                return f"job {str(job_id)!r} has neither runs-on nor uses"
    for event, config in workflow.triggers.items():
        if isinstance(config, dict):
            for one, other in EXCLUSIVE_FILTERS:
                if one in config and other in config:
                    return f"the event {str(event)!r} has both {one} and {other}"
    return ""


def called_path(job: dict) -> str | None:
    """The path of the workflow file a job calls, when it is one in this repository: `./path`, or `$/path`,
    which the checker also reads as this repository (decision D-065; before issue #182 the audit took `$/` for
    another repository's workflow). `uses: ./` or `$/` alone gives "", the path of no file: a call to a file
    that was not read."""
    target = job["calls"] or ""
    return target[2:] if wf_mod.is_local_reference(target) else None


def self_repository_call(job: dict) -> bool:
    """Whether a job calls a workflow written with `$/`. GitHub's changelog of 2026-07-30 introduced `$/` for
    actions in the workflow's own repository; whether a job's `uses:` takes it for a reusable workflow was
    not established when this was written (issue #182), so such a call is never counted as one GitHub runs."""
    return (job["calls"] or "").startswith("$/")


def _resolve_calls(files: list[dict]) -> None:
    """Join each job that calls a workflow in this repository to the jobs it calls.

    The called jobs learn which events reach them (a job in a reusable workflow runs for whatever started
    its caller), and the caller learns the names its checks are reported under. Calls can nest, so this is
    repeated until nothing changes. The events only grow, so they always settle, however long the chain.
    Names in a cycle of calls can keep changing: once the events have settled and MAX_PASSES have run,
    every caller's names are left unknown, which is the safe reading for names."""
    by_path = {file["path"]: file for file in files if not file["error"]}

    def events():
        return [[job["called_from"] for job in file["jobs"]] for file in by_path.values()]

    def names():
        return [[(job["check"]["names"], job["doubt"]) for job in file["jobs"]] for file in by_path.values()]

    passes = 0
    while True:
        before = (events(), names())
        _resolve_once(by_path)
        passes += 1
        if (events(), names()) == before:
            return
        if passes >= MAX_PASSES and events() == before[0]:
            for file in by_path.values():
                for job in file["jobs"]:
                    if job["check"]["kind"] == "calls":
                        job["check"]["names"] = None
            return


MAX_PASSES = 200


def _resolve_once(by_path: dict) -> None:
    """One pass of _resolve_calls."""
    for file in by_path.values():
        for job in file["jobs"]:
            called = by_path.get(called_path(job) or "")
            if called is None:
                continue
            reach = sorted((set(job["triggers"]) | set(job["called_from"])) - {"workflow_call"})
            # A caller reports the names of the workflow it calls, so a doubt about that file is its doubt too.
            if called.get("doubt") or any(inner.get("doubt") for inner in called["jobs"]):
                note = f"it calls {called['path']}, which GitHub may read otherwise than the audit does"
                if note not in job["doubt"]:
                    job["doubt"] = job["doubt"] + [note]
            names: list[str] | None = []
            for inner in called["jobs"]:
                inner["called_from"] = sorted(set(inner["called_from"]) | set(reach))
                inner_names = inner["check"]["names"]
                prefixes = job["check"].get("prefixes")
                if names is None or inner_names is None or prefixes is None:
                    names = None
                elif len(names) + len(prefixes) * len(inner_names) > MAX_MATRIX_NAMES:
                    # Counted before the names are written out (flagship slice 2d.2g: 256 x 256 names per
                    # caller were built, then dropped).
                    names = None
                else:
                    names += [f"{prefix} / {inner_name}" for prefix in prefixes for inner_name in inner_names]
                    if inner["advisory"]:
                        advisory = job["check"].setdefault("advisory_names", [])
                        advisory += [f"{prefix} / {inner_name}" for prefix in prefixes for inner_name in inner_names
                                     if f"{prefix} / {inner_name}" not in advisory]
            if job["check"]["kind"] == "calls":
                job["check"]["names"] = names if names is None or len(names) <= MAX_MATRIX_NAMES else None


def read(root: str | Path) -> dict:
    """Read the workflow files and the checker's configuration under ``root``."""
    root = Path(root)
    try:
        root, paths = wf_mod.locate(root)
    except OSError as exc:
        return not_read(f"the directory could not be read ({exc.strerror or type(exc).__name__})")
    if not (root / ".github" / "workflows").is_dir():
        return not_read("there is no .github/workflows directory there")
    files = []
    for path in paths:
        rel = path.relative_to(root).as_posix()
        try:
            with open(path, "rb") as handle:
                raw = handle.read(MAX_WORKFLOW_BYTES + 1)
            if len(raw) > MAX_WORKFLOW_BYTES:
                raise ValueError("it is larger than 2 MB")
            text = raw.decode("utf-8")
        except OSError as exc:
            files.append({"path": rel, "error": f"cannot be read ({exc.strerror or type(exc).__name__})",
                          "problems": [], "triggers": {}, "jobs": []})
            continue
        except ValueError as exc:
            reason = "it is not UTF-8 text" if isinstance(exc, UnicodeError) else str(exc)
            files.append({"path": rel, "error": f"cannot be read ({reason})", "problems": [], "triggers": {},
                          "jobs": []})
            continue
        try:
            files.append(_file(rel, text))
        except (RecursionError, TypeError, ValueError, KeyError, AttributeError, IndexError) as exc:
            # A file this module could not make sense of is recorded as unread, never skipped.
            files.append({"path": rel, "error": f"could not be read as a workflow ({type(exc).__name__})",
                          "problems": [], "triggers": {}, "jobs": []})
            continue
        if files[-1]["error"]:
            continue
        doubt = files[-1]["doubt"]
        if not (path.name.endswith((".yml", ".yaml")) and path.name not in (".yml", ".yaml")):
            doubt.append("its name is not NAME.yml or NAME.yaml in lower case, and whether GitHub runs such a file "
                         "is not established")
        if any(p.is_symlink() for p in (root / ".github", root / ".github" / "workflows", path)):
            doubt.append("it is, or is in, a symbolic link, and whether GitHub follows one is not established")
        for job in files[-1]["jobs"]:
            job["doubt"] = list(doubt)
    _resolve_calls(files)
    usage = {"format": FORMAT, "read": True, "reason": "", "root": str(root), "files": files, "config": None,
             "config_error": "",
             # GitHub's lockfile for actions (its changelog of 2026-10-28, as read by the review of slice
             # 2d.2g; not read here): a tag it locks may meet the pinning requirement.
             "actions_lock": (root / ".github" / "workflows" / "actions.lock").exists()}
    from obaaf import checker  # imported here: the checker is large, and --help should not load it

    try:
        config = checker.Config.load(root)
    except checker.ConfigError as exc:
        usage["config_error"] = wf_mod.one_line(str(exc), 300)
    except Exception as exc:  # noqa: BLE001 - a configuration nobody could read protects nothing, and says so
        usage["config_error"] = f"it could not be read ({type(exc).__name__})"
    else:
        if config.path:
            usage["config"] = {"path": Path(config.path).relative_to(root).as_posix(),
                               "protected_secrets": dict(sorted(config.protected_secrets.items()))}
    return usage
