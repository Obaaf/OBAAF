"""What the settings audit reads from GitHub, and how each answer is recorded.

Every setting in :data:`SETTINGS` ends up in the snapshot with one of four statuses:

- ``read``: the value is in the snapshot.
- ``partial``: some of it was read; ``problems`` names each part that was not.
- ``unread``: it was not read; ``reason_code`` and ``reason`` say why, and ``needs`` says what GitHub's
  reference asks of a caller.
- ``not_applicable``: the setting does not exist for this repository.

Nothing is left out. A setting that was not read is in the snapshot as ``unread``, never missing, so that
nothing built on the snapshot can mistake "not read" for "nothing there".

Inside a value, three things are kept apart:

- ``null`` means not known: GitHub did not give it, or it was not read.
- A part that does not apply is left out (the list of selected actions when every action is allowed).
- A known "none" is written out: ``false``, ``0``, an empty list, or a word such as ``"any"``.

Answers are checked against the shape GitHub documents. A field whose absence could be mistaken for "none"
must be present, or the setting is recorded as unread with the code ``unexpected``. The one place where
absence is read as a value is classic branch protection, whose sections GitHub leaves out when they are not
configured; there an absent section is recorded as not required, the reading that reports less protection.

What each endpoint needs was read from GitHub's REST reference on 2026-11-12 (docs/settings-audit.md lists
the pages).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote

from obaaf import __version__
from obaaf.audit.github import API_VERSION, Answer, Client, plain, quoted

FORMAT = "obaaf-settings-snapshot/v0.1"
STATUSES = ("read", "partial", "unread", "not_applicable")
# Why something was not read. The codes are stable; the wording beside them in a snapshot is for people.
REASONS = {
    "no_token": "not requested, because no token was given and GitHub does not show this without one",
    "unauthorized": "GitHub did not accept the token",
    "forbidden": "GitHub refused: the caller is not allowed to read it",
    "not_found": "GitHub answered 404, which it also sends when the caller may not see something",
    "rate_limited": "GitHub's rate limit was reached",
    "network": "no answer was received",
    "server_error": "GitHub had an error",
    "unexpected": "the answer did not have the shape GitHub documents",
    "withheld": "GitHub left it out of an answer it otherwise gave, or may have",
    "depends": "not requested, because something it depends on was not read",
    # Only ever in a snapshot read back from a file: a setting added to this list after an earlier version of
    # obaaf wrote the file (snapshot.ADDED_LATER), which that version did not read.
    "not_recorded": "this snapshot was taken by a version of obaaf that did not read it",
}
OWNER_REPO = re.compile(r"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.{1,2}\Z)[A-Za-z0-9._-]{1,100}\Z")
ROLE_ORDER = ("admin", "maintain", "push", "triage", "pull")
ROLE_NAMES = {"admin": "admin", "maintain": "maintain", "push": "write", "triage": "triage", "pull": "read"}
CLASSIC_FLAGS = ("required_linear_history", "allow_force_pushes", "allow_deletions", "block_creations",
                 "required_conversation_resolution", "required_signatures", "lock_branch")
# Every field of classic branch protection, by the object it is in, as GitHub's REST reference gives them
# ("Get branch protection" and "Update branch protection", https://docs.github.com/en/rest/branches/branch-protection,
# API version 2026-03-10, read on 2026-11-13). The two examples differ (the first has no `block_creations`,
# `required_signatures`, `checks` or `strict`), so the fields of both, and of the update's body parameters, are
# here. A field in none of these is kept with its value under ``other_fields`` (its place written as a dotted
# path), and the settings rules answer "cannot tell" for its branch: a field this version does not know may add
# a requirement, or a way around one. `allow_fork_syncing` is known and read by no rule: it is about pulling
# from upstream into a locked branch. Inside `restrictions`, `dismissal_restrictions` and the bypass allowances,
# the members of `users`, `teams` and `apps` are GitHub's user, team and app objects and are not checked here.
CLASSIC_FIELDS = {
    "": ("url", "required_status_checks", "enforce_admins", "required_pull_request_reviews", "restrictions",
         "required_linear_history", "allow_force_pushes", "allow_deletions", "block_creations",
         "required_conversation_resolution", "required_signatures", "lock_branch", "allow_fork_syncing"),
    "required_status_checks": ("url", "strict", "contexts", "contexts_url", "checks", "enforcement_level"),
    "enforce_admins": ("url", "enabled"),
    "required_pull_request_reviews": ("url", "dismissal_restrictions", "dismiss_stale_reviews",
                                      "require_code_owner_reviews", "required_approving_review_count",
                                      "require_last_push_approval", "bypass_pull_request_allowances"),
    "required_pull_request_reviews.dismissal_restrictions": ("url", "users_url", "teams_url", "users", "teams",
                                                             "apps"),
    "required_pull_request_reviews.bypass_pull_request_allowances": ("users", "teams", "apps"),
    "restrictions": ("url", "users_url", "teams_url", "apps_url", "users", "teams", "apps"),
    "required_signatures": ("url", "enabled"),
    **{flag: ("enabled",) for flag in ("required_linear_history", "allow_force_pushes", "allow_deletions",
                                       "block_creations", "required_conversation_resolution", "lock_branch",
                                       "allow_fork_syncing")},
}
# The name ``other_fields`` gives the object at the top of the answer; every other place is named by its path.
CLASSIC_TOP = "branch_protection"
# The fields of each entry of `required_status_checks.checks`, by the same reference. A field outside them is
# kept under the place ``required_status_checks.checks``, with the context, app and value of each entry that has it.
CLASSIC_CHECK_FIELDS = ("context", "app_id")
CLASSIC_CHECKS = "required_status_checks.checks"
# Every place ``other_fields`` may name.
CLASSIC_PLACES = tuple(k or CLASSIC_TOP for k in CLASSIC_FIELDS) + (CLASSIC_CHECKS,)
# An environment's custom deployment protection rules (flagship slice 2b.9b), each a GitHub App that must
# approve a job that names the environment before the job runs. GitHub lists them on their own,
# "GET /repos/{owner}/{repo}/environments/{environment_name}/deployment_protection_rules" (REST reference
# "Deployment protection rules", API version 2026-03-10, read on 2026-11-26): "Gets all custom deployment
# protection rules that are enabled for an environment. Anyone with read access to the repository can use
# this endpoint", with the "Actions" repository permission (read), and "without authentication ... if only
# public resources are requested". The answer is {"total_count", "custom_deployment_protection_rules": [{"id",
# "node_id", "enabled", "app": {"id", "node_id", "slug", "integration_url"}}]}; the reference lists no paging.
# The page on environments does not say whether such a rule also appears in an environment's
# `protection_rules`, so both are read. Each environment of a snapshot this version writes has the field:
# a list (empty when there is none), or null when it could not be read, with a problem keyed by the
# environment's name. A snapshot an earlier version wrote has no such field, and that means "not read".
CUSTOM_RULES = "custom_protection_rules"
CUSTOM_RULES_KEY = "custom_deployment_protection_rules"


@dataclass(frozen=True)
class Setting:
    key: str
    title: str
    needs: str        # what GitHub's REST reference says a caller needs to read it
    public: bool      # the reference says it can be read without a token on a public repository
    paths: tuple[str, ...]
    used_for: str     # the question it helps answer
    note: str = ""    # what to do when the audit cannot read it and should not be given the access to


SETTINGS: tuple[Setting, ...] = (
    Setting("repository", "The repository", '"Metadata" repository permission (read)', True,
            ("/repos/{owner}/{repo}",),
            "whether it is public, and which branch is the default"),
    Setting("rulesets", "Rulesets and their rules", '"Metadata" repository permission (read)', True,
            ("/repos/{owner}/{repo}/rulesets", "/repos/{owner}/{repo}/rulesets/{id}"),
            "required approvals, required checks and what else a branch or tag must satisfy"),
    Setting("ruleset_bypass_actors", "Who may bypass each ruleset", "write access to the ruleset", False,
            ("/repos/{owner}/{repo}/rulesets/{id}",),
            "whether someone can skip the required reviews and checks",
            "GitHub returns the bypass list to nobody else, and OBAAF asks nobody for write access. An "
            "administrator can read it in the repository's settings, under Rules."),
    Setting("branch_rules", "Rules in force on each audited branch", '"Metadata" repository permission (read)',
            True, ("/repos/{owner}/{repo}/rules/branches/{branch}",),
            "the active rules from every level (repository and organisation) taken together"),
    Setting("branches", "Each audited branch, as anyone may see it", '"Contents" repository permission (read)',
            True, ("/repos/{owner}/{repo}/branches/{branch}",),
            "whether GitHub calls the branch protected, and the required checks it shows publicly"),
    Setting("branch_protection", "Classic branch protection", '"Administration" repository permission (read)',
            False, ("/repos/{owner}/{repo}/branches/{branch}/protection",),
            "required reviews and checks set the older way, and whether administrators are held to them"),
    Setting("environments", "Environments: reviewers and which branches may deploy",
            '"Actions" repository permission (read)', True,
            ("/repos/{owner}/{repo}/environments",
             "/repos/{owner}/{repo}/environments/{name}/deployment-branch-policies",
             "/repos/{owner}/{repo}/environments/{name}/deployment_protection_rules"),
            "whether a job on any branch can reach an environment's secrets"),
    Setting("environment_secrets", "Names of the secrets in each environment",
            '"Environments" repository permission (read)', False,
            ("/repos/{owner}/{repo}/environments/{name}/secrets",),
            "which secrets are kept behind an environment (names only; GitHub never returns values)"),
    Setting("repository_secrets", "Names of the repository's secrets", '"Secrets" repository permission (read)',
            False, ("/repos/{owner}/{repo}/actions/secrets",),
            "which secrets every workflow on every branch can read (names only)"),
    Setting("organization_secrets", "Names of the organisation secrets this repository receives",
            '"Secrets" repository permission (read)', False, ("/repos/{owner}/{repo}/actions/organization-secrets",),
            "which organisation secrets every workflow on every branch can read (names only)"),
    Setting("actions_permissions", "Which actions may run, and whether they must be pinned",
            '"Administration" repository permission (read)', False,
            ("/repos/{owner}/{repo}/actions/permissions", "/repos/{owner}/{repo}/actions/permissions/selected-actions"),
            "whether a workflow's actions are allowed, and whether GitHub enforces pinning to a commit"),
    Setting("workflow_permissions", "What the workflow token may do by default",
            '"Administration" repository permission (read)', False,
            ("/repos/{owner}/{repo}/actions/permissions/workflow",),
            "what a job without a permissions block gets, and whether workflows may approve pull requests"),
    Setting("fork_pull_requests", "Approval before workflows run on fork pull requests",
            '"Administration" repository permission (read)', False,
            ("/repos/{owner}/{repo}/actions/permissions/fork-pr-contributor-approval",
             "/repos/{owner}/{repo}/actions/permissions/fork-pr-workflows-private-repos"),
            "who can run a pull request workflow without a maintainer's approval"),
    Setting("actions_policies", "Actions policies: who and which events may start a workflow",
            '"Administration" repository permission (write)', False,
            ("/repos/{owner}/{repo}/actions/policies", "/repos/{owner}/{repo}/actions/policies/{id}"),
            "whether a trigger a workflow uses is blocked before any job starts",
            "GitHub's reference asks for write access even to read these, and OBAAF asks nobody for write "
            "access. An administrator can read them in the repository's settings."),
    Setting("collaborators", "How many accounts hold each role",
            "write, maintain or admin access to the repository, by GitHub's reference", False,
            ("/repos/{owner}/{repo}/collaborators",),
            "whether a required approval can be given by anyone other than the author (counts only, no names)"),
    # Added by flagship slice 2b.10 (#456 item 4). Read from GitHub's REST reference "REST API endpoints for
    # self-hosted runners" (https://docs.github.com/en/rest/actions/self-hosted-runners, API version 2026-03-10,
    # read on 2026-11-30): "List self-hosted runners for a repository" needs the "Administration" repository
    # permission (read), and "Authenticated users must have admin access to the repository"; nothing on the
    # page says it can be read without a token. Its answer is {"total_count", "runners": [...]}, each runner
    # with `id`, `name`, `os`, `status`, `busy`, `ephemeral`, `version` and `labels` ({"id", "name", "type"},
    # the type "read-only" for the labels GitHub gives and "custom" for the others). Runners registered to the
    # organisation (which reach a repository through a runner group's policy) and GitHub-hosted larger runners
    # are not in this list, and runners registered just in time for one job are in it only while they exist.
    # On 2026-11-30 GitHub answered a workflow's own token 403, "Resource not accessible by integration", with
    # X-Accepted-GitHub-Permissions "administration=read" (the live workflow on slice 2b.10's pull request).
    Setting("self_hosted_runners", "The repository's own self-hosted runners",
            '"Administration" repository permission (read)', False, ("/repos/{owner}/{repo}/actions/runners",),
            "whether a fork's pull request can name a self-hosted runner of the repository, and which of them "
            "are not ephemeral (names, systems and labels only)",
            "GitHub shows this list only to an administrator of the repository, or to an app with the "
            "\"Administration\" permission. An administrator can see it in the repository's settings, under "
            "Actions, Runners."),
    # Added by flagship slice 2d.47 (#470 item 1, the checker's half of #456 item 4). "List GitHub-hosted runners
    # for an organization" (https://docs.github.com/en/rest/actions/hosted-runners). This session could not read
    # that page (a web fetch of docs.github.com needs a permission no one is there to give); what is written here
    # rests on two readings of it posted on issue #470 on 2026-11-30: the endpoint needs the organisation's
    # "Administration" permission (read), there is no repository-level endpoint, and each runner has a `name` and a
    # `runner_group_id` and no labels. The answer is taken to be {"total_count", "runners": [...]}, as GitHub's other
    # runner lists are; an answer of another shape is recorded as not read, never as an empty list. Only the name
    # and the platform are kept: the public IP addresses, sizes, status and activity are left out of a file meant
    # to be committed, and no rule weighs them. Larger runners shared from an enterprise, if any, are not taken to
    # be in this list.
    Setting("hosted_runners", "The organisation's GitHub-hosted larger runners",
            '"Administration" organization permission (read)', False, ("/orgs/{org}/actions/hosted-runners",),
            "which runner labels name a GitHub-hosted larger runner, which takes each job on a new virtual machine "
            "(names and platforms only)",
            "GitHub shows this list only to an owner of the organisation, or to an app with the organisation's "
            "\"Administration\" permission. An owner can see the larger runners in the organisation's settings, "
            "under Actions, Runners."),
    # Added by flagship slice 2b.16 (#470 item 2). Read from GitHub's REST reference "REST API endpoints for
    # self-hosted runner groups" (https://docs.github.com/en/rest/actions/self-hosted-runner-groups, API version
    # 2026-03-10, read on 2026-12-01 by a sub-agent of the session that wrote this): "List self-hosted runner
    # groups for an organization" "Lists all self-hosted runner groups configured in an organization and inherited
    # from an enterprise"; it needs the "Self-hosted runners" organization permission (read), or `admin:org` for a
    # classic token, and nothing on the page says it can be read without a token. Its answer is {"total_count",
    # "runner_groups": [...]}, each group with `id`, `name`, `visibility` (`selected`, `all` or `private`: "You can
    # select all repositories, select individual repositories, or limit access to private repositories"),
    # `default`, `inherited`, `allows_public_repositories` ("Whether the runner group can be used by `public`
    # repositories", false unless set), `restricted_to_workflows` ("the runner group will be restricted to running
    # only the workflows specified in the `selected_workflows` array") and URLs. The page lists no endpoint under
    # /repos/{owner}/{repo} for groups. "List repository access to a self-hosted runner group" answers
    # {"total_count", "repositories": [...]} with full repository objects, and "List self-hosted runners in a group"
    # answers {"total_count", "runners": [...]} in the shape of the repository's list (that part of the page was read
    # only through a summary). The page on managing access with groups
    # (https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/managing-access-to-
    # self-hosted-runners-using-groups, read the same day) says: "By default, only private repositories can access
    # runners in a runner group, but you can override this", and "If no group is specified during the registration
    # process, runners are automatically added to the default group." None of it has been seen live.
    Setting("runner_groups", "The organisation's runner groups that may reach this repository",
            '"Self-hosted runners" organization permission (read)', False,
            ("/orgs/{org}/actions/runner-groups", "/orgs/{org}/actions/runner-groups/{id}/repositories",
             "/orgs/{org}/actions/runner-groups/{id}/runners"),
            "whether a fork's pull request can name a self-hosted runner of the organisation through a runner group "
            "this repository may use (group and runner names, systems and labels only)",
            "GitHub shows the groups only to an owner of the organisation, or to an app with the organisation's "
            "\"Self-hosted runners\" permission. An owner can see them in the organisation's settings, under "
            "Actions, Runner groups."),
)
BY_KEY = {s.key: s for s in SETTINGS}


class Shape(ValueError):
    """An answer did not have the shape GitHub documents."""


# ---------------------------------------------------------------- entries
def _read(value) -> dict:
    return {"status": "read", "value": value}


def _unread(setting: Setting, code: str, reason: str, accepted: str = "") -> dict:
    entry = {"status": "unread", "reason_code": code, "reason": reason, "needs": setting.needs}
    if accepted:
        entry["accepted_permissions"] = accepted
    return entry


def _failed(setting: Setting, answer: Answer) -> dict:
    return _unread(setting, answer.code, answer.why, answer.accepted)


def _problem(key: str, what: str, code: str, reason: str, accepted: str = "") -> dict:
    """One part that was not read. ``key`` identifies the part for programs; ``what`` is for people."""
    problem = {"key": key, "what": what, "reason_code": code, "reason": reason}
    if accepted:
        problem["accepted_permissions"] = accepted
    return problem


def _answer_problem(key: str, what: str, answer: Answer) -> dict:
    return _problem(key, what, answer.code, answer.why, answer.accepted)


def _in_order(problems: list[dict]) -> list[dict]:
    """Problems by key, numbers before names, so that the order GitHub listed things in changes nothing."""
    return sorted(problems, key=lambda p: (0, int(p["key"]), "") if p["key"].isdecimal() and p["key"].isascii()
                  else (1, 0, p["key"]))


def _partial(setting: Setting, value, problems: list[dict]) -> dict:
    return {"status": "partial", "value": value, "problems": _in_order(problems), "needs": setting.needs}


def _outcome(setting: Setting, value, problems: list[dict], total: int) -> dict:
    """read when every part was read, unread when none was, partial otherwise."""
    if not problems:
        return _read(value)
    problems = _in_order(problems)
    if len({p["key"] for p in problems}) >= total:
        # One reason has to stand for all of them. A refusal says more than a rate limit that came after
        # it, or than "not asked because something else was not read", so one of those is not chosen
        # while there is anything else: a refused setting must not look as if only the limit stopped it.
        telling = [p for p in problems if p["reason_code"] not in ("rate_limited", "depends")]
        one = (telling or problems)[0]
        reason = one["reason"] if total <= 1 else f"none of {total} could be read; one of them: {one['reason']}"
        return _unread(setting, one["reason_code"], reason, one.get("accepted_permissions", ""))
    return _partial(setting, value, problems)


def _not_applicable(reason: str) -> dict:
    return {"status": "not_applicable", "reason": reason}


# ---------------------------------------------------------------- shape checks
def _obj(value, what: str) -> dict:
    if not isinstance(value, dict):
        raise Shape(f"{what} was not an object")
    return value


def _array(obj: dict, key: str, what: str) -> list:
    """A list that must be there: an absent list is not an empty one."""
    value = obj.get(key)
    if not isinstance(value, list):
        raise Shape(f"{what} had no list {key!r}")
    return value


def _clean(value: str, what: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise Shape(f"{what} held text that is not valid Unicode") from None
    return value


def _text(obj: dict, key: str, what: str, optional: bool = False):
    value = obj.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise Shape(f"{what} had no text field {key!r}")
    return _clean(value, what)


def _flag(obj: dict, key: str, what: str, optional: bool = False):
    value = obj.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, bool):
        raise Shape(f"{what} had no true/false field {key!r}")
    return value


def _number(obj: dict, key: str, what: str, optional: bool = False):
    value = obj.get(key)
    if value is None and optional:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or abs(value) > 2 ** 53:
        raise Shape(f"{what} had no whole-number field {key!r}")
    return value


def _json_safe(value, what: str, depth: int = 0):
    """A copy of ``value`` if it is plain JSON of modest depth; parameters are kept as GitHub sent them."""
    if depth > 12:
        raise Shape(f"{what} was nested too deeply")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise Shape(f"{what} held a number that is not finite")
        return value
    if isinstance(value, str):
        return _clean(value, what)
    if isinstance(value, list):
        return [_json_safe(v, what, depth + 1) for v in value]
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise Shape(f"{what} had a key that was not text")
        return {_clean(k, what): _json_safe(v, what, depth + 1) for k, v in sorted(value.items())}
    raise Shape(f"{what} was not plain JSON")


def _rules(obj: dict, what: str) -> list[dict]:
    rules = []
    for rule in _array(obj, "rules", what):
        rule = _obj(rule, f"a rule of {what}")
        parameters = rule.get("parameters")
        # A rule such as "deletion" has no parameters, and GitHub then sends none. That is recorded as
        # null, not as an empty object: for a rule that should have parameters, "none came" is not "none set".
        rules.append({"type": _text(rule, "type", f"a rule of {what}"),
                      "parameters": _json_safe(_obj(parameters, "a rule's parameters"), what)
                      if parameters is not None else None})
    return sorted(rules, key=lambda r: (r["type"], json.dumps(r["parameters"], sort_keys=True)))


def _names(items: list, what: str) -> list[str]:
    return sorted(_text(_obj(item, what), "name", what) for item in items)


def _segment(name: str) -> str:
    """One path segment, fully encoded, so that no name can address anything but itself."""
    encoded = quote(name, safe="")
    return encoded.replace(".", "%2E") if encoded in (".", "..") else encoded


# ---------------------------------------------------------------- the reader
class _Reader:
    def __init__(self, client: Client, owner: str, repo: str, branches: tuple[str, ...]) -> None:
        self.client = client
        self.base = f"/repos/{owner}/{repo}"
        self.extra_branches = branches
        self.branches: list[str] = []
        self.settings: dict[str, dict] = {}
        self.viewer: dict = {"authenticated": client.authenticated}
        self.repository: dict | None = None
        self.listed_rulesets: set[int] | None = None

    # -- helpers
    def _skip_without_token(self, key: str) -> bool:
        setting = BY_KEY[key]
        if self.client.authenticated or setting.public:
            return False
        self.settings[key] = _unread(setting, "no_token", "not requested: no token was given, and GitHub does "
                                                          "not show this without one")
        return True

    def _guarded(self, key: str, fn) -> None:
        """Run one reader; an answer of the wrong shape makes that setting unread, never a crash or a guess."""
        try:
            fn()
        except Shape as exc:
            self.settings[key] = _unread(BY_KEY[key], "unexpected",
                                         f"the answer did not have the shape GitHub documents: {plain(exc)}")
        except (TypeError, KeyError, AttributeError, IndexError, RecursionError, ValueError) as exc:
            # Not foreseen above. It is still an answer this reader could not make sense of, and the honest
            # record of that is "unread", not a crash halfway through an audit.
            self.settings[key] = _unread(BY_KEY[key], "unexpected",
                                         "the answer could not be read as GitHub documents it "
                                         f"({type(exc).__name__})")
        self.settings.setdefault(key, _unread(BY_KEY[key], "unexpected", "the reader recorded no result"))

    # -- 1. the repository itself
    def read_repository(self) -> None:
        setting = BY_KEY["repository"]
        answer = self.client.get(self.base)
        if not answer.ok:
            self.settings["repository"] = _failed(setting, answer)
            return
        body = _obj(answer.data, "the repository")
        full_name = _text(body, "full_name", "the repository")
        if not OWNER_REPO.match(full_name):
            raise Shape("the repository's full name was not OWNER/REPO")
        owner = _obj(body.get("owner"), "the repository's owner")
        private = _flag(body, "private", "the repository")
        visibility = _text(body, "visibility", "the repository", optional=True) or (
            "private" if private else "public")
        value = {"full_name": full_name, "visibility": visibility,
                 "default_branch": _text(body, "default_branch", "the repository"),
                 "owner": _text(owner, "login", "the repository's owner"),
                 "owner_type": _text(owner, "type", "the repository's owner"),
                 "fork": _flag(body, "fork", "the repository", optional=True),
                 "archived": _flag(body, "archived", "the repository", optional=True)}
        permissions = body.get("permissions")
        if isinstance(permissions, dict):
            self.viewer["repository_permissions"] = {k: v for k, v in sorted(permissions.items())
                                                     if k in ROLE_ORDER and isinstance(v, bool)}
        self.repository = value
        self.settings["repository"] = _read(value)
        # Later requests use the name GitHub gave back, so a renamed or moved repository is not asked for
        # through a redirect every time.
        self.base = f"/repos/{value['full_name']}"
        self.branches = sorted(set(self.extra_branches) | {value["default_branch"]},
                               key=lambda b: (b != value["default_branch"], b))

    # -- 2 and 3. rulesets, and who may bypass them
    def read_rulesets(self) -> None:
        setting, bypass_setting = BY_KEY["rulesets"], BY_KEY["ruleset_bypass_actors"]
        listing = self.client.get_all(f"{self.base}/rulesets?includes_parents=true")
        if not listing.ok:
            self.settings["rulesets"] = _failed(setting, listing)
            self.settings["ruleset_bypass_actors"] = _unread(
                bypass_setting, "depends", "not requested: the rulesets themselves were not read")
            return
        ids = []
        for item in listing.data:
            ruleset_id = _number(_obj(item, "a ruleset in the list"), "id", "a ruleset in the list")
            if ruleset_id <= 0 or ruleset_id in ids:
                raise Shape("a ruleset's id was not a positive number, or was listed twice")
            ids.append(ruleset_id)
        rulesets, problems, bypass, bypass_problems, can_bypass = [], [], [], [], []
        for item, ruleset_id in zip(listing.data, ids):
            label = f"ruleset {ruleset_id} {quoted(item.get('name', ''))}"
            detail = self.client.get(f"{self.base}/rulesets/{ruleset_id}?includes_parents=true")
            if not detail.ok:
                problems.append(_answer_problem(str(ruleset_id), label, detail))
                bypass_problems.append(_problem(str(ruleset_id), label, "depends",
                                                "the ruleset itself was not read"))
                continue
            body = _obj(detail.data, label)
            if _number(body, "id", label) != ruleset_id:
                raise Shape(f"the answer for {label} was for another ruleset")
            conditions = body.get("conditions")
            rulesets.append({
                "id": ruleset_id, "name": _text(body, "name", label),
                "target": _text(body, "target", label, optional=True),
                "source_type": _text(body, "source_type", label, optional=True),
                "source": _text(body, "source", label, optional=True),
                "enforcement": _text(body, "enforcement", label),
                "conditions": _json_safe(_obj(conditions, f"the conditions of {label}"), label)
                if conditions is not None else None,
                "rules": _rules(body, label)})
            if isinstance(body.get("current_user_can_bypass"), str):
                can_bypass.append({"ruleset_id": ruleset_id,
                                   "can_bypass": _clean(body["current_user_can_bypass"], label)})
            actors = body.get("bypass_actors")
            if actors is None:
                bypass_problems.append(_problem(
                    str(ruleset_id), label, "withheld",
                    "GitHub left the bypass list out of its answer, as it does for a caller without write "
                    "access to the ruleset"))
            elif not isinstance(actors, list):
                raise Shape(f"the bypass list of {label} was not a list")
            elif not actors:
                # GitHub's reference says the list is "only returned" to a caller with write access to the
                # ruleset. It does not say whether anyone else gets no field or an empty one, and nothing
                # in an answer shows which kind of caller this is. Until that is settled against GitHub,
                # an empty list is not recorded as "nobody".
                bypass_problems.append(_problem(
                    str(ruleset_id), label, "withheld",
                    "GitHub returned an empty bypass list. It shows the real list only to a caller with "
                    "write access to the ruleset, and it is not established that it sends anyone else no "
                    "list rather than an empty one, so this is not recorded as \"nobody may bypass\""))
            else:
                bypass.append({"ruleset_id": ruleset_id, "actors": sorted(
                    ({"actor_type": _text(_obj(a, "a bypass actor"), "actor_type", "a bypass actor"),
                      "actor_id": _number(a, "actor_id", "a bypass actor", optional=True),
                      "bypass_mode": _text(a, "bypass_mode", "a bypass actor", optional=True)} for a in actors),
                    key=lambda a: (a["actor_type"], a["actor_id"] or 0, a["bypass_mode"] or ""))})
        self.listed_rulesets = set(ids)
        self.settings["rulesets"] = _outcome(setting, sorted(rulesets, key=lambda r: r["id"]), problems, len(ids))
        if can_bypass:
            self.viewer["can_bypass_rulesets"] = sorted(can_bypass, key=lambda c: c["ruleset_id"])
        if not ids:
            self.settings["ruleset_bypass_actors"] = _not_applicable("no ruleset applies to this repository")
        else:
            self.settings["ruleset_bypass_actors"] = _outcome(
                bypass_setting, sorted(bypass, key=lambda b: b["ruleset_id"]), bypass_problems, len(ids))

    def cross_check_rulesets(self) -> None:
        """A rule in force on a branch must come from a ruleset the list named, or the list was not whole."""
        rules, listed = self.settings.get("branch_rules", {}), self.listed_rulesets
        if listed is None or rules.get("status") not in ("read", "partial"):
            return
        unlisted = sorted({r["ruleset_id"] for found in rules["value"].values() for r in found} - listed)
        if not unlisted:
            return
        reason = ("a rule in force on an audited branch comes from this ruleset, which the list of rulesets "
                  "did not include")
        for key in ("rulesets", "ruleset_bypass_actors"):
            entry = self.settings[key]
            added = [_problem(str(i), f"ruleset {i}", "unexpected", reason) for i in unlisted]
            if entry["status"] in ("read", "partial"):
                self.settings[key] = _partial(BY_KEY[key], entry["value"], entry.get("problems", []) + added)
            elif entry["status"] == "not_applicable":
                self.settings[key] = _unread(BY_KEY[key], "unexpected", f"ruleset {unlisted[0]}: {reason}")

    # -- 4, 5 and 6. the audited branches
    def read_branch_rules(self) -> None:
        value, problems = {}, []
        for branch in self.branches:
            answer = self.client.get_all(f"{self.base}/rules/branches/{_segment(branch)}")
            if not answer.ok:
                problems.append(_answer_problem(branch, f"branch {plain(branch, 80)}", answer))
                continue
            rules = []
            for rule in answer.data:
                rule = _obj(rule, "a branch rule")
                parameters = rule.get("parameters")
                # Every rule in force says which ruleset it comes from. Without that the check that the
                # list of rulesets was whole could not be made, so a rule that does not say is not accepted.
                ruleset_id = _number(rule, "ruleset_id", "a branch rule")
                if ruleset_id <= 0:
                    raise Shape("a branch rule's ruleset id was not a positive number")
                rules.append({"type": _text(rule, "type", "a branch rule"),
                              "ruleset_id": ruleset_id,
                              "ruleset_source_type": _text(rule, "ruleset_source_type", "a branch rule", optional=True),
                              "ruleset_source": _text(rule, "ruleset_source", "a branch rule", optional=True),
                              "parameters": _json_safe(_obj(parameters, "a rule's parameters"), "a branch rule")
                              if parameters is not None else None})
            value[branch] = sorted(rules, key=lambda r: (r["type"], r["ruleset_id"],
                                                          json.dumps(r["parameters"], sort_keys=True)))
        self.settings["branch_rules"] = _outcome(BY_KEY["branch_rules"], value, problems, len(self.branches))

    def read_branches(self) -> None:
        value, problems = {}, []
        for branch in self.branches:
            answer = self.client.get(f"{self.base}/branches/{_segment(branch)}")
            if not answer.ok:
                problems.append(_answer_problem(branch, f"branch {plain(branch, 80)}", answer))
                continue
            body = _obj(answer.data, "the branch")
            entry = {"protected": _flag(body, "protected", "the branch"), "public_protection": None}
            protection = body.get("protection")
            if protection is not None:
                protection = _obj(protection, "the branch's protection")
                checks = protection.get("required_status_checks")
                entry["public_protection"] = {
                    "enabled": _flag(protection, "enabled", "the branch's protection", optional=True),
                    "required_status_checks": _status_checks(checks) if checks is not None else None}
            value[branch] = entry
        self.settings["branches"] = _outcome(BY_KEY["branches"], value, problems, len(self.branches))

    def read_branch_protection(self) -> None:
        if self._skip_without_token("branch_protection"):
            return
        value, problems = {}, []
        for branch in self.branches:
            answer = self.client.get(f"{self.base}/branches/{_segment(branch)}/protection")
            if answer.status == 404 and answer.exact == "Branch not protected":
                # GitHub's reference documents the 404 but not this message; it is what GitHub sends to a
                # caller who may read branch protection when the branch has none. Any other 404 stays unread.
                value[branch] = {"exists": False}
            elif not answer.ok:
                problems.append(_answer_problem(branch, f"branch {plain(branch, 80)}", answer))
            else:
                value[branch] = _classic_protection(_obj(answer.data, "the branch protection"))
        self.settings["branch_protection"] = _outcome(BY_KEY["branch_protection"], value, problems,
                                                      len(self.branches))

    # -- 7 and 8. environments and their secrets
    def read_environments(self) -> None:
        setting = BY_KEY["environments"]
        listing = self.client.get_all(f"{self.base}/environments", key="environments")
        if not listing.ok:
            self.settings["environments"] = _failed(setting, listing)
            return
        value, problems = [], []
        for item in listing.data:
            env = _environment(_obj(item, "an environment"))
            if env["name"] in {e["name"] for e in value}:
                raise Shape("an environment was listed twice")
            if env["deployment_branches"] == "selected":
                answer = self.client.get_all(
                    f"{self.base}/environments/{_segment(env['name'])}/deployment-branch-policies",
                    key="branch_policies")
                if answer.ok:
                    env["branch_policies"] = sorted(
                        ({"name": _text(_obj(p, "a branch policy"), "name", "a branch policy"),
                          "type": _text(p, "type", "a branch policy", optional=True)} for p in answer.data),
                        key=lambda p: (p["name"], p["type"] or ""))
                else:
                    env["branch_policies"] = None
                    problems.append(_answer_problem(
                        env["name"], f"the branch and tag patterns of environment {quoted(env['name'])}", answer))
            self.read_custom_rules(env, problems)
            value.append(env)
        value.sort(key=lambda e: e["name"])
        self.settings["environments"] = _partial(setting, value, problems) if problems else _read(value)

    def read_custom_rules(self, env: dict, problems: list[dict]) -> None:
        """One environment's custom deployment protection rules (:data:`CUSTOM_RULES`). An answer that fails,
        or that does not have the documented shape, makes this part of the environment not read (null, with a
        problem keyed by its name), never "none", and leaves the rest of what was read of it."""
        what = f"the custom deployment protection rules of environment {quoted(env['name'])}"
        answer = self.client.get_all(f"{self.base}/environments/{_segment(env['name'])}/deployment_protection_rules",
                                     key=CUSTOM_RULES_KEY)
        env[CUSTOM_RULES] = None
        if not answer.ok:
            problems.append(_answer_problem(env["name"], what, answer))
            return
        try:
            env[CUSTOM_RULES] = _custom_rules(answer.data, what)
        except Shape as exc:
            problems.append(_problem(env["name"], what, "unexpected",
                                     f"the answer did not have the shape GitHub documents: {plain(exc)}"))

    def read_environment_secrets(self) -> None:
        setting = BY_KEY["environment_secrets"]
        if self._skip_without_token("environment_secrets"):
            return
        environments = self.settings.get("environments", {})
        if environments.get("status") not in ("read", "partial"):
            self.settings["environment_secrets"] = _unread(
                setting, "depends", "not requested: the list of environments was not read")
            return
        names = [e["name"] for e in environments["value"]]
        if not names:
            self.settings["environment_secrets"] = _not_applicable("the repository has no environments")
            return
        value, problems = {}, []
        for name in names:
            answer = self.client.get_all(f"{self.base}/environments/{_segment(name)}/secrets", key="secrets")
            if answer.ok:
                value[name] = _names(answer.data, "a secret")
            else:
                problems.append(_answer_problem(name, f"environment {quoted(name)}", answer))
        self.settings["environment_secrets"] = _outcome(setting, value, problems, len(names))

    # -- 9 and 10. secrets every job can read
    def read_secret_names(self, key: str, path: str) -> None:
        if key == "organization_secrets" and self.repository["owner_type"] == "User":
            self.settings[key] = _not_applicable("the repository belongs to a user, not an organisation")
            return
        if self._skip_without_token(key):
            return
        answer = self.client.get_all(f"{self.base}{path}", key="secrets")
        self.settings[key] = _read(_names(answer.data, "a secret")) if answer.ok else _failed(BY_KEY[key], answer)

    # -- 11, 12 and 13. Actions settings
    def read_actions_permissions(self) -> None:
        setting = BY_KEY["actions_permissions"]
        if self._skip_without_token("actions_permissions"):
            return
        answer = self.client.get(f"{self.base}/actions/permissions")
        if not answer.ok:
            self.settings["actions_permissions"] = _failed(setting, answer)
            return
        body = _obj(answer.data, "the Actions permissions")
        value = {"enabled": _flag(body, "enabled", "the Actions permissions"),
                 "allowed_actions": _text(body, "allowed_actions", "the Actions permissions", optional=True),
                 "sha_pinning_required": _flag(body, "sha_pinning_required", "the Actions permissions",
                                               optional=True)}
        if value["allowed_actions"] == "selected":
            selected = self.client.get(f"{self.base}/actions/permissions/selected-actions")
            if not selected.ok:
                value["selected_actions"] = None
                self.settings["actions_permissions"] = _partial(setting, value, [
                    _answer_problem("selected_actions", "the list of selected actions", selected)])
                return
            chosen = _obj(selected.data, "the selected actions")
            patterns = _array(chosen, "patterns_allowed", "the selected actions")
            if not all(isinstance(p, str) for p in patterns):
                raise Shape("an allowed-actions pattern was not text")
            value["selected_actions"] = {
                "github_owned_allowed": _flag(chosen, "github_owned_allowed", "the selected actions"),
                "verified_allowed": _flag(chosen, "verified_allowed", "the selected actions"),
                "patterns_allowed": sorted(_clean(p, "an allowed-actions pattern") for p in patterns)}
        self.settings["actions_permissions"] = _read(value)

    def read_workflow_permissions(self) -> None:
        if self._skip_without_token("workflow_permissions"):
            return
        answer = self.client.get(f"{self.base}/actions/permissions/workflow")
        if not answer.ok:
            self.settings["workflow_permissions"] = _failed(BY_KEY["workflow_permissions"], answer)
            return
        body = _obj(answer.data, "the workflow permissions")
        self.settings["workflow_permissions"] = _read({
            "default_workflow_permissions": _text(body, "default_workflow_permissions", "the workflow permissions"),
            "can_approve_pull_request_reviews": _flag(body, "can_approve_pull_request_reviews",
                                                      "the workflow permissions")})

    def read_fork_pull_requests(self) -> None:
        setting = BY_KEY["fork_pull_requests"]
        if self._skip_without_token("fork_pull_requests"):
            return
        answer = self.client.get(f"{self.base}/actions/permissions/fork-pr-contributor-approval")
        if not answer.ok:
            self.settings["fork_pull_requests"] = _failed(setting, answer)
            return
        value = {"approval_policy": _text(_obj(answer.data, "the fork approval policy"), "approval_policy",
                                          "the fork approval policy")}
        if self.repository["visibility"] != "public":
            private = self.client.get(f"{self.base}/actions/permissions/fork-pr-workflows-private-repos")
            if not private.ok:
                value["private_repository"] = None
                self.settings["fork_pull_requests"] = _partial(setting, value, [_answer_problem(
                    "private_repository", "the settings for fork pull requests on a private repository", private)])
                return
            body = _obj(private.data, "the private fork settings")
            value["private_repository"] = {
                k: _flag(body, k, "the private fork settings")
                for k in ("run_workflows_from_fork_pull_requests", "send_write_tokens_to_workflows",
                          "send_secrets_and_variables", "require_approval_for_fork_pr_workflows")}
        self.settings["fork_pull_requests"] = _read(value)

    # -- 14. Actions policies
    def read_actions_policies(self) -> None:
        setting = BY_KEY["actions_policies"]
        if self._skip_without_token("actions_policies"):
            return
        listing = self.client.get_all(f"{self.base}/actions/policies?has_parents=true", key="policies")
        if not listing.ok:
            self.settings["actions_policies"] = _failed(setting, listing)
            return
        ids = []
        for item in listing.data:
            policy_id = _number(_obj(item, "a policy in the list"), "id", "a policy in the list")
            if policy_id <= 0 or policy_id in ids:
                raise Shape("a policy's id was not a positive number, or was listed twice")
            ids.append(policy_id)
        value, problems = [], []
        for item, policy_id in zip(listing.data, ids):
            label = f"policy {policy_id} {quoted(item.get('name', ''))}"
            detail = self.client.get(f"{self.base}/actions/policies/{policy_id}")
            if not detail.ok:
                problems.append(_answer_problem(str(policy_id), label, detail))
                continue
            body = _obj(detail.data, label)
            if _number(body, "id", label) != policy_id:
                raise Shape(f"the answer for {label} was for another policy")
            conditions = body.get("conditions")
            value.append({"id": policy_id, "name": _text(body, "name", label),
                          "source_type": _text(body, "source_type", label, optional=True),
                          "source": _text(body, "source", label, optional=True),
                          "enforcement": _text(body, "enforcement", label),
                          "target": _text(body, "target", label, optional=True),
                          "conditions": _json_safe(_obj(conditions, f"the conditions of {label}"), label)
                          if conditions is not None else None,
                          "rules": _rules(body, label)})
        self.settings["actions_policies"] = _outcome(setting, sorted(value, key=lambda p: p["id"]), problems,
                                                     len(ids))

    # -- 15. collaborators, as counts
    def read_collaborators(self) -> None:
        if self._skip_without_token("collaborators"):
            return
        answer = self.client.get_all(f"{self.base}/collaborators?affiliation=all")
        if not answer.ok:
            self.settings["collaborators"] = _failed(BY_KEY["collaborators"], answer)
            return
        counts = {name: 0 for name in ROLE_NAMES.values()}
        seen = set()
        for item in answer.data:
            item = _obj(item, "a collaborator")
            login = _text(item, "login", "a collaborator").lower()
            if login in seen:
                raise Shape("a collaborator was listed twice")
            seen.add(login)
            permissions = _obj(item.get("permissions"), "a collaborator's permissions")
            # All five must be there as true or false. A missing "admin" is not "not an administrator":
            # read that way, an administrator would be counted in whichever lower role came next.
            held = {r: _flag(permissions, r, "a collaborator's permissions") for r in ROLE_ORDER}
            role = next((r for r in ROLE_ORDER if held[r]), None)
            if role is None:
                raise Shape("a collaborator had no permission set to true")
            counts[ROLE_NAMES[role]] += 1
        self.settings["collaborators"] = _read({"total": len(seen), "by_role": counts})

    # -- 16. the repository's own self-hosted runners (flagship slice 2b.10)
    def read_self_hosted_runners(self) -> None:
        if self._skip_without_token("self_hosted_runners"):
            return
        answer = self.client.get_all(f"{self.base}/actions/runners", key="runners")
        if not answer.ok:
            self.settings["self_hosted_runners"] = _failed(BY_KEY["self_hosted_runners"], answer)
            return
        self.settings["self_hosted_runners"] = _read(_runners(answer.data))

    # -- 17. the organisation's GitHub-hosted larger runners (flagship slice 2d.47)
    def read_hosted_runners(self) -> None:
        if self.repository["owner_type"] == "User":
            self.settings["hosted_runners"] = _not_applicable("the repository belongs to a user, not an organisation")
            return
        if self._skip_without_token("hosted_runners"):
            return
        answer = self.client.get_all(f"/orgs/{_segment(self.repository['owner'])}/actions/hosted-runners",
                                     key="runners")
        if not answer.ok:
            self.settings["hosted_runners"] = _failed(BY_KEY["hosted_runners"], answer)
            return
        self.settings["hosted_runners"] = _read(_hosted_runners(answer.data))

    # -- 18. the organisation's runner groups that may reach this repository (flagship slice 2b.16)
    def read_runner_groups(self) -> None:
        """Every runner group of the organisation that may reach this repository (:func:`group_reaches` is not
        False), with whether this repository is among a `selected` group's repositories and the group's
        self-hosted runners. A group that cannot reach it is left out, with its runners and its list of
        repositories, which would only name other repositories. A part of a group that could not be read (its
        repositories, or its runners) is null, with a problem keyed by the group's name, and the group is kept."""
        setting = BY_KEY["runner_groups"]
        if self.repository["owner_type"] == "User":
            self.settings["runner_groups"] = _not_applicable("the repository belongs to a user, not an organisation")
            return
        if self._skip_without_token("runner_groups"):
            return
        org = f"/orgs/{_segment(self.repository['owner'])}/actions/runner-groups"
        listing = self.client.get_all(org, key="runner_groups")
        if not listing.ok:
            self.settings["runner_groups"] = _failed(setting, listing)
            return
        groups = [_runner_group(_obj(item, "a runner group")) for item in listing.data]
        names = [group["name"] for group, _ in groups]
        if len(set(names)) != len(names):
            # Drift and the report know a group by its name; two with one name would hide one of them.
            raise Shape("two runner groups had the same name")
        visibility = self.repository["visibility"]
        value, problems = [], []
        for group, ident in sorted(groups, key=lambda pair: pair[0]["name"]):
            if group["visibility"] == "selected":
                # Its list of repositories is asked for only where nothing else already keeps the group out (a
                # group closed to public repositories, for a public one).
                group["this_repository"] = None
                if group_reaches(group, visibility) is False:
                    continue
                group["this_repository"] = self._this_repository_in(org, ident, group["name"], problems)
            if group_reaches(group, visibility) is False:
                continue
            group["runners"] = self._group_runners(org, ident, group["name"], problems)
            value.append(group)
        self.settings["runner_groups"] = _partial(setting, value, problems) if problems else _read(value)

    def _this_repository_in(self, org: str, ident: int, name: str, problems: list[dict]):
        """Whether this repository is among a `selected` group's repositories: True or False, or None (with a
        problem) when the list could not be read. Names are compared in any letter case, as GitHub compares them."""
        what = f"which repositories may use runner group {quoted(name)}"
        answer = self.client.get_all(f"{org}/{ident}/repositories", key="repositories")
        if not answer.ok:
            problems.append(_answer_problem(name, what, answer))
            return None
        try:
            listed = {_text(_obj(item, "a repository of a runner group"), "full_name",
                            "a repository of a runner group").casefold() for item in answer.data}
        except Shape as exc:
            problems.append(_problem(name, what, "unexpected",
                                     f"the answer did not have the shape GitHub documents: {plain(exc)}"))
            return None
        return self.repository["full_name"].casefold() in listed

    def _group_runners(self, org: str, ident: int, name: str, problems: list[dict]):
        """A group's self-hosted runners as :func:`_runners` keeps them, or None (with a problem) when they could not
        be read."""
        what = f"the self-hosted runners in runner group {quoted(name)}"
        answer = self.client.get_all(f"{org}/{ident}/runners", key="runners")
        if not answer.ok:
            problems.append(_answer_problem(name, what, answer))
            return None
        try:
            return _runners(answer.data)
        except Shape as exc:
            problems.append(_problem(name, what, "unexpected",
                                     f"the answer did not have the shape GitHub documents: {plain(exc)}"))
            return None

    # -- everything
    def run(self) -> None:
        self._guarded("repository", self.read_repository)
        if self.repository is None:
            for setting in SETTINGS[1:]:
                self.settings[setting.key] = _unread(
                    setting, "depends", "not requested: the repository itself could not be read")
            return
        self._guarded("rulesets", self.read_rulesets)
        self.settings.setdefault("ruleset_bypass_actors", _unread(
            BY_KEY["ruleset_bypass_actors"], "depends", "the rulesets themselves were not read"))
        self._guarded("branch_rules", self.read_branch_rules)
        self.cross_check_rulesets()
        self._guarded("branches", self.read_branches)
        self._guarded("branch_protection", self.read_branch_protection)
        self._guarded("environments", self.read_environments)
        self._guarded("environment_secrets", self.read_environment_secrets)
        self._guarded("repository_secrets", lambda: self.read_secret_names("repository_secrets", "/actions/secrets"))
        self._guarded("organization_secrets",
                      lambda: self.read_secret_names("organization_secrets", "/actions/organization-secrets"))
        self._guarded("actions_permissions", self.read_actions_permissions)
        self._guarded("workflow_permissions", self.read_workflow_permissions)
        self._guarded("fork_pull_requests", self.read_fork_pull_requests)
        self._guarded("actions_policies", self.read_actions_policies)
        self._guarded("collaborators", self.read_collaborators)
        self._guarded("self_hosted_runners", self.read_self_hosted_runners)
        self._guarded("hosted_runners", self.read_hosted_runners)
        self._guarded("runner_groups", self.read_runner_groups)


# The words GitHub's reference gives a runner group's `visibility` (flagship slice 2b.16).
GROUP_VISIBILITIES = ("all", "selected", "private")


def _runner_group(item: dict) -> tuple[dict, int]:
    """One runner group of the organisation as the snapshot keeps it, and its id, which is used only to ask for
    its repositories and runners and is not kept (the name identifies it, as a runner's does). Kept: the name,
    `visibility` (as GitHub gives it; a word the reference does not list is kept, and no rule reads it as giving or
    refusing access), whether it is the default group and whether it is inherited from an enterprise, and the two
    switches that narrow who may use it, `allows_public_repositories` and `restricted_to_workflows`, each null
    where GitHub did not give it. Left out: the list of selected workflows, which names other repositories'
    files, and the URLs."""
    what = "a runner group"
    return ({"name": _text(item, "name", what),
             "visibility": _text(item, "visibility", what),
             "default": _flag(item, "default", what, optional=True),
             "inherited": _flag(item, "inherited", what, optional=True),
             "allows_public_repositories": _flag(item, "allows_public_repositories", what, optional=True),
             "restricted_to_workflows": _flag(item, "restricted_to_workflows", what, optional=True)},
            _number(item, "id", what))


def group_reaches(group: dict, visibility: str | None):
    """Whether a runner group's runners may run this repository's jobs, from what the group and the repository
    say: True, False, or None where that is not known. ``visibility`` is the repository's (`public`, `private` or
    `internal`, or None). What GitHub's reference establishes, and only that:

    - a group that does not allow public repositories (`allows_public_repositories` false) does not reach a public
      one ("Whether the runner group can be used by public repositories");
    - `selected` reaches only the repositories listed for it (``this_repository``);
    - `private` reaches private repositories, and not public ones while the public switch is off ("limit access to
      private repositories"; with the switch on, which of the two wins is not said, and with it not given nothing is
      said, so both are not known);
    - `all` reaches every repository of the organisation, a public one only where the first point allows it.

    Not known, and so None: a `visibility` word the reference does not list, `allows_public_repositories` not
    given for a public repository, a `selected` group whose repositories could not be read, an `internal`
    repository and a `private` group (the reference does not say whether "private" takes in internal ones), and a
    repository whose visibility is not known. ``restricted_to_workflows`` is not weighed here: a group that reaches
    the repository may still take only some of its workflows, which the rule weighs."""
    allowed = group.get("allows_public_repositories")
    kind = group.get("visibility")
    answers = []
    if visibility == "public":
        answers.append(allowed if isinstance(allowed, bool) else None)
    elif visibility not in ("private", "internal"):
        answers.append(None)
    if kind == "all":
        answers.append(True)
    elif kind == "selected":
        listed = group.get("this_repository")
        answers.append(listed if isinstance(listed, bool) else None)
    elif kind == "private":
        # A public repository and a group limited to private ones: kept out only where the public switch is off as
        # well (the review of slice 2b.16). The guide calls the switch an override, and no page says which of the
        # two wins when both are set.
        answers.append(True if visibility == "private" else
                       (False if allowed is False else None) if visibility == "public" else None)
    else:
        answers.append(None)
    if False in answers:
        return False
    return None if None in answers else True


def _runners(items: list) -> list[dict]:
    """The repository's self-hosted runners, by name. Kept: the name, the system, whether the runner is ephemeral
    and its labels. Left out: the id, the status, whether it is busy and its version, which change from one read
    to the next and which no rule weighs, so that a drift check is not about them. ``ephemeral`` is null where
    GitHub did not give it: not known, which no rule reads as ephemeral. Two runners with one name are refused,
    as two collaborators with one login are: one would hide the other."""
    runners, seen = [], set()
    for item in items:
        item = _obj(item, "a self-hosted runner")
        name = _text(item, "name", "a self-hosted runner")
        if name in seen:
            raise Shape("two self-hosted runners had the same name")
        seen.add(name)
        labels = []
        for label in _array(item, "labels", "a self-hosted runner"):
            label = _obj(label, "a runner's label")
            labels.append({"name": _text(label, "name", "a runner's label"),
                           "type": _text(label, "type", "a runner's label", optional=True)})
        runners.append({"name": name, "os": _text(item, "os", "a self-hosted runner", optional=True),
                        "ephemeral": _flag(item, "ephemeral", "a self-hosted runner", optional=True),
                        "labels": sorted(labels, key=lambda l: (l["name"], l["type"] or ""))})
    return sorted(runners, key=lambda r: r["name"])


def _hosted_runners(items: list) -> list[dict]:
    """The organisation's GitHub-hosted larger runners, by name: the name and the platform (null where GitHub did
    not give it). A job names a larger runner by a label GitHub gives it, its name (the readings on #470), so two
    with one name are refused: which of them a label names would not be known."""
    runners, seen = [], set()
    for item in items:
        item = _obj(item, "a GitHub-hosted runner")
        name = _text(item, "name", "a GitHub-hosted runner")
        if name in seen:
            raise Shape("two GitHub-hosted runners had the same name")
        seen.add(name)
        runners.append({"name": name, "platform": _text(item, "platform", "a GitHub-hosted runner", optional=True)})
    return sorted(runners, key=lambda r: r["name"])


def _status_checks(value) -> dict:
    """Required status checks as GitHub lists them. The names must be there; the newer ``checks`` list,
    which older answers lack, is null when it is absent."""
    value = _obj(value, "the required status checks")
    contexts = _array(value, "contexts", "the required status checks")
    if not all(isinstance(c, str) for c in contexts):
        raise Shape("a required check's name was not text")
    checks = value.get("checks")
    if checks is not None:
        if not isinstance(checks, list):
            raise Shape("the required status checks had a 'checks' field that was not a list")
        checks = sorted(({"context": _text(_obj(c, "a required check"), "context", "a required check"),
                          "app_id": _number(c, "app_id", "a required check", optional=True)} for c in checks),
                        key=lambda c: (c["context"], c["app_id"] or 0))
    return {"strict": _flag(value, "strict", "the required status checks", optional=True),
            "enforcement_level": _text(value, "enforcement_level", "the required status checks", optional=True),
            "contexts": sorted(_clean(c, "a required check") for c in contexts), "checks": checks}


def _enabled(body: dict, key: str):
    value = body.get(key)
    return value["enabled"] if isinstance(value, dict) and isinstance(value.get("enabled"), bool) else None


def _who(value: dict, what: str) -> dict:
    """The users, teams and apps of a classic allowance or restriction, by login or slug. A group GitHub
    did not list is null, not empty."""
    out = {}
    for group, field_name in (("users", "login"), ("teams", "slug"), ("apps", "slug")):
        members = value.get(group)
        if members is None:
            out[group] = None
        elif not isinstance(members, list):
            raise Shape(f"{what} had a list of {group} that was not a list")
        else:
            out[group] = sorted(_text(_obj(m, what), field_name, what) for m in members)
    return out


def _classic_protection(body: dict) -> dict:
    """Classic branch protection. GitHub leaves a section out when it is not configured, so an absent
    section is recorded as not required: the reading that reports less protection, never more. The object
    must still be recognisable as a protection (it says whether administrators are held to it)."""
    admins = _enabled(body, "enforce_admins")
    if admins is None:
        raise Shape("the branch protection did not say whether administrators are held to it")
    checks, reviews, restrictions = (body.get(k) for k in (
        "required_status_checks", "required_pull_request_reviews", "restrictions"))
    if reviews is not None:
        reviews = _obj(reviews, "the required reviews")
        allowances = reviews.get("bypass_pull_request_allowances")
        reviews = {
            "required": True,
            "required_approving_review_count": _number(reviews, "required_approving_review_count",
                                                       "the required reviews", optional=True),
            "dismiss_stale_reviews": _flag(reviews, "dismiss_stale_reviews", "the required reviews", optional=True),
            "require_code_owner_reviews": _flag(reviews, "require_code_owner_reviews", "the required reviews",
                                                optional=True),
            "require_last_push_approval": _flag(reviews, "require_last_push_approval", "the required reviews",
                                                optional=True),
            # Absent could mean nobody or not shown, and "nobody" is the comfortable reading: null.
            "bypass_allowances": _who(_obj(allowances, "the review bypass allowances"),
                                      "the review bypass allowances") if allowances is not None else None}
    out = {"exists": True, "enforce_admins": admins,
           "required_status_checks": {"required": True, **_status_checks(checks)} if checks is not None
           else {"required": False},
           "required_pull_request_reviews": reviews if reviews is not None else {"required": False},
           "restrictions": {"restricted": True, **_who(_obj(restrictions, "the push restrictions"),
                                                       "the push restrictions")} if restrictions is not None
           else {"restricted": False},
           **{key: _enabled(body, key) for key in CLASSIC_FLAGS}}
    other = _other_fields(body)
    if other:
        # Written only when there is one, so that a snapshot an earlier version took, which has no such
        # field, still compares equal with one taken now of the same settings (drift, 2b.3).
        out["other_fields"] = other
    return out


def _at(body: dict, where: str):
    obj = body
    for step in where.split(".") if where else ():
        obj = obj.get(step) if isinstance(obj, dict) else None
    return obj


def _other_fields(body: dict) -> dict:
    """The fields of a classic protection answer that the reader does not read, as GitHub sent them, by the
    place they are in (:data:`CLASSIC_PLACES`). Empty when there are none.

    That is: a field :data:`CLASSIC_FIELDS` does not list; a known field that should be an object and is
    something else (``"lock_branch": true``), which the reader would otherwise record as not known and
    pass over; a flag's ``enabled`` that is not true or false (null included), or a flag with none; and a field of an entry of
    ``required_status_checks.checks`` other than its context and app, as a list of the context, app and value
    of each entry that has it."""
    what = "the branch protection"
    out: dict = {}

    def keep(place: str, name: str, value) -> None:
        out.setdefault(place, {})[_clean(name, what)] = _json_safe(value, what)

    for where, known in CLASSIC_FIELDS.items():
        obj = _at(body, where)
        if not isinstance(obj, dict):
            continue
        if "enabled" in known and "enabled" not in obj:
            # A flag sent with no `enabled` would be recorded as not known: kept whole, at the top.
            keep(CLASSIC_TOP, where, obj)
            continue
        for name, value in obj.items():
            path = f"{where}.{name}" if where else name
            if name not in known:
                keep(where or CLASSIC_TOP, name, value)
            elif path in CLASSIC_FIELDS and value is not None and not isinstance(value, dict):
                keep(where or CLASSIC_TOP, name, value)
            elif name == "enabled" and not isinstance(value, bool):
                # null included: the reader would record it as not known, and no rule reads that.
                keep(where, name, value)
    checks = _at(body, CLASSIC_CHECKS)
    if isinstance(checks, list):
        extra: dict = {}
        for item in checks:
            for name, value in (item.items() if isinstance(item, dict) else ()):
                if name not in CLASSIC_CHECK_FIELDS:
                    # Kept with the check it is on, so that drift sees it move from one check to another.
                    extra.setdefault(name, []).append({"context": item.get("context"), "app_id": item.get("app_id"),
                                                       "value": value})
        for name, values in extra.items():
            out.setdefault(CLASSIC_CHECKS, {})[_clean(name, what)] = sorted(
                _json_safe(values, what), key=lambda v: json.dumps(v, sort_keys=True))
    return {place: dict(sorted(fields.items())) for place, fields in sorted(out.items())}


def _environment(item: dict) -> dict:
    name = _text(item, "name", "an environment")
    what = f"environment {quoted(name)}"
    if "deployment_branch_policy" not in item:
        # Missing is not the same as null: null means any branch may deploy, and that must not be assumed.
        raise Shape(f"{what} had no deployment_branch_policy field")
    policy = item["deployment_branch_policy"]
    if policy is None:
        branches = "any"
    else:
        policy = _obj(policy, f"the branch policy of {what}")
        protected = _flag(policy, "protected_branches", what)
        custom = _flag(policy, "custom_branch_policies", what)
        if protected == custom:
            raise Shape(f"the branch policy of {what} was neither protected branches nor selected ones")
        branches = "protected" if protected else "selected"
    # Whether administrators may bypass the rules: null when GitHub did not say, never left out, because
    # leaving a part out means it does not apply.
    env = {"name": name, "deployment_branches": branches, "wait_timer": 0, "reviewers": [],
           "prevent_self_review": None, "other_protection_rules": [],
           "can_admins_bypass": _flag(item, "can_admins_bypass", what, optional=True)}
    for rule in _array(item, "protection_rules", what):
        rule = _obj(rule, f"a protection rule of {what}")
        kind = _text(rule, "type", f"a protection rule of {what}")
        if kind == "wait_timer":
            env["wait_timer"] = _number(rule, "wait_timer", what)
        elif kind == "required_reviewers":
            listed = []
            for entry in _array(rule, "reviewers", what):
                entry = _obj(entry, f"a reviewer of {what}")
                who = _obj(entry.get("reviewer"), f"a reviewer of {what}")
                kind_of = _text(entry, "type", f"a reviewer of {what}")
                listed.append({"type": kind_of,
                               "name": _text(who, "slug" if kind_of == "Team" else "login", f"a reviewer of {what}"),
                               "id": _number(who, "id", f"a reviewer of {what}", optional=True)})
            env["reviewers"] = sorted(listed, key=lambda r: (r["type"], r["name"]))
            env["prevent_self_review"] = _flag(rule, "prevent_self_review", what, optional=True)
        elif kind != "branch_policy":  # branch_policy only says that deployment_branch_policy is set
            env["other_protection_rules"].append(kind)
    env["other_protection_rules"].sort()
    return env


def _custom_rules(items: list, what: str) -> list[dict]:
    """Each custom deployment protection rule as the app that runs it and whether it is enabled. GitHub's
    reference says the list holds the enabled ones; a rule it marks as not enabled is kept as it came, and
    the settings rules count only one marked enabled."""
    rules = []
    for item in items:
        item = _obj(item, f"a rule in {what}")
        app = _obj(item.get("app"), f"the app of a rule in {what}")
        rules.append({"app": _text(app, "slug", f"the app of a rule in {what}"),
                      "app_id": _number(app, "id", f"the app of a rule in {what}", optional=True),
                      "enabled": _flag(item, "enabled", f"a rule in {what}")})
    return sorted(rules, key=lambda r: (r["app"], r["app_id"] if r["app_id"] is not None else -1, r["enabled"]))


def check_branches(branches) -> None:
    for branch in branches:
        if not branch or any(ch in branch for ch in "*?[\\ ~^:") or branch.startswith("-") or plain(branch) != branch:
            raise ValueError("--branch takes one branch name without wildcards")


def take(client: Client, repository: str, branches: tuple[str, ...] = (), now: datetime | None = None) -> dict:
    """Read every setting in :data:`SETTINGS` for ``OWNER/REPO`` and return the snapshot."""
    if not OWNER_REPO.match(repository or ""):
        raise ValueError("expected OWNER/REPO")
    check_branches(branches)
    owner, repo = repository.split("/")
    reader = _Reader(client, owner, repo, tuple(branches))
    reader.run()
    full_name = reader.repository["full_name"] if reader.repository else repository
    snapshot = {
        "format": FORMAT,
        "repository": full_name,
        "api": client.api,
        "api_version": API_VERSION,
        "taken_at": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": f"obaaf {__version__}",
        "viewer": reader.viewer,
        "branches": reader.branches,
        "settings": {s.key: reader.settings[s.key] for s in SETTINGS},
        "requests": list(client.requests),
    }
    if full_name.lower() != repository.lower():
        snapshot["requested_as"] = repository
    from obaaf.audit.snapshot import settle  # imported here: that module imports this one

    return settle(snapshot)
