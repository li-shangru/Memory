"""An agent can ask for an Inbox scan, but only the owner can let it happen.

Sealing takes the owner's files out of the Inbox for good. Every test here puts
the production approval function back and stands in only for macOS itself.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any, cast

import pytest
from test_owner_presence import SyntheticOwnerPresenceAdapter

from memory import inbox, mcp_server
from memory.inbox import ScanSelection, ScanSelectionFile
from memory.model import Authorship, RuntimePaths, Sensitivity
from memory.sources import list_batches, list_sources
from memory.ui import owner_presence

BODY = "Synthetic note: the copper gallery opens at noon.\n"
SCAN = {"authorship": "external", "sensitivity": "sensitive"}

type Owner = Callable[..., SyntheticOwnerPresenceAdapter]


@pytest.fixture
def owner(monkeypatch: pytest.MonkeyPatch) -> Owner:
    """Restore the real approval path and answer the macOS prompt as told."""
    monkeypatch.setattr(
        mcp_server,
        "require_inbox_scan_owner_presence",
        owner_presence.require_inbox_scan_owner_presence,
    )
    monkeypatch.setattr(inbox.SystemClock, "sleep", lambda _self, _seconds: None)

    def answer(
        outcome: str = "verified", **options: Any
    ) -> SyntheticOwnerPresenceAdapter:
        adapter = SyntheticOwnerPresenceAdapter(outcome=outcome, **options)
        monkeypatch.setattr(
            owner_presence, "_production_owner_presence_verifier", lambda: adapter
        )
        return adapter

    return answer


def drop(paths: RuntimePaths, *names: str) -> dict[str, tuple[bytes, int]]:
    for name in names:
        (paths.inbox / name).write_text(f"{name}: {BODY}", encoding="utf-8")
    return inbox_files(paths)


def inbox_files(paths: RuntimePaths) -> dict[str, tuple[bytes, int]]:
    return {
        path.name: (path.read_bytes(), path.stat().st_ino)
        for path in paths.inbox.iterdir()
    }


def scan(paths: RuntimePaths, **arguments: object) -> dict[str, Any]:
    result = mcp_server.call_tool(paths, "inbox.scan", {**SCAN, **arguments})
    return cast("dict[str, Any]", result["structuredContent"])


def assert_nothing_sealed(
    paths: RuntimePaths, before: dict[str, tuple[bytes, int]]
) -> None:
    assert inbox_files(paths) == before
    assert not any(paths.inbox_claims.iterdir())
    assert list_batches(paths).items == ()
    assert list_sources(paths).items == ()


@pytest.mark.parametrize("outcome", ("cancelled", "unavailable", "hang"))
def test_scan_without_the_owner_seals_and_moves_nothing(
    synthetic_store: RuntimePaths,
    owner: Owner,
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
) -> None:
    """Catch an agent emptying the Inbox when the owner said no or was away."""
    monkeypatch.setattr(owner_presence, "OWNER_PRESENCE_TIMEOUT_SECONDS", 0.01)
    before = drop(synthetic_store, "a.md", "b.md")
    prompt = owner(outcome)

    refused = scan(synthetic_store)

    assert refused["error"] == {"code": "owner_approval_required", "retryable": False}
    assert prompt.calls == 1
    assert_nothing_sealed(synthetic_store, before)

    # A refusal uses nothing up: the owner can still approve the same files.
    owner()
    assert scan(synthetic_store)["data"]["source_count"] == 2
    assert inbox_files(synthetic_store) == {}


def test_owner_is_asked_about_the_exact_files_before_they_move(
    synthetic_store: RuntimePaths, owner: Owner
) -> None:
    """Catch a prompt that hides what is taken or arrives after the fact."""
    before = drop(synthetic_store, "a.md", "b.md", "c.md", "d.md", "e.md")
    seen: list[dict[str, tuple[bytes, int]]] = []
    prompt = owner(during=lambda: seen.append(inbox_files(synthetic_store)))

    sealed = scan(synthetic_store)["data"]

    assert sealed["source_count"] == 5
    assert seen == [before]
    (reason,) = prompt.reasons
    assert reason.startswith(
        "Memory: let a connected AI client take 5 files out of your Inbox and keep "
        "the contents for good, marked sensitive and of external authorship ("
    )
    assert reason.endswith("). First 3 of 5 file names: “a.md”, “b.md”, “c.md”")


@pytest.mark.parametrize(
    "receipt",
    (
        {"receipt_lease_id": "foreign-synthetic-lease"},
        {"receipt_binding": object()},
        {"receipt_verified_at_ns": 1},
    ),
)
def test_an_approval_for_something_else_seals_nothing(
    synthetic_store: RuntimePaths, owner: Owner, receipt: dict[str, object]
) -> None:
    """Catch an old or foreign approval being replayed into a scan."""
    before = drop(synthetic_store, "a.md")
    owner(**receipt)
    assert scan(synthetic_store)["error"]["code"] == "owner_approval_required"
    assert_nothing_sealed(synthetic_store, before)


@pytest.mark.parametrize("swap", ("replace", "rewrite_in_place"))
def test_a_file_changed_while_the_owner_decides_is_not_sealed(
    synthetic_store: RuntimePaths, owner: Owner, swap: str
) -> None:
    """Catch an approval for one file sealing other bytes under its name."""
    drop(synthetic_store, "a.md", "b.md")
    target = synthetic_store.inbox / "a.md"
    changed = target.read_bytes()[::-1]

    def tamper() -> None:
        times = target.stat()
        if swap == "replace":
            replacement = synthetic_store.inbox / ".replacement"
            replacement.write_bytes(changed)
            os.replace(replacement, target)
        else:
            target.write_bytes(changed)
        os.utime(target, ns=(times.st_atime_ns, times.st_mtime_ns))

    owner(during=tamper)
    scan(synthetic_store)

    # The same-size, same-time rewrite is only visible to the content hash.
    names = {source.original_name for source in list_sources(synthetic_store).items}
    assert "a.md" not in names
    assert target.read_bytes() == changed


def test_a_refused_scan_does_not_hide_files_that_arrive_afterwards(
    synthetic_store: RuntimePaths, owner: Owner
) -> None:
    """Catch a declined batch making the next one look empty."""
    drop(synthetic_store, "a.md")
    owner("cancelled")
    assert scan(synthetic_store)["error"]["code"] == "owner_approval_required"
    (synthetic_store.inbox / "a.md").unlink()
    drop(synthetic_store, "b.md")

    owner()
    sealed = scan(synthetic_store)
    assert sealed["data"]["source_count"] == 1
    assert "issues" not in sealed


def test_a_file_added_while_the_owner_decides_waits_for_the_next_scan(
    synthetic_store: RuntimePaths, owner: Owner
) -> None:
    """Catch an approval stretching over a file the prompt never named."""
    drop(synthetic_store, "a.md")
    owner(during=lambda: drop(synthetic_store, "late.md") and None)
    assert scan(synthetic_store)["data"]["source_count"] == 1
    assert set(inbox_files(synthetic_store)) == {"late.md"}


@pytest.mark.parametrize(
    "extra",
    (
        {"approved": True},
        {"confirm": True},
        {"owner_approval": "yes"},
        {"force": True},
    ),
)
def test_no_argument_answers_for_the_owner(
    synthetic_store: RuntimePaths, owner: Owner, extra: dict[str, object]
) -> None:
    """Catch an agent approving its own scan with a flag."""
    before = drop(synthetic_store, "a.md")
    prompt = owner()
    assert scan(synthetic_store, **extra)["error"]["code"] == "invalid_argument"
    assert prompt.calls == 0
    assert_nothing_sealed(synthetic_store, before)


@pytest.mark.parametrize("trust_elicitation", (False, True))
def test_a_client_reply_never_answers_for_the_owner(
    synthetic_store: RuntimePaths, owner: Owner, trust_elicitation: bool
) -> None:
    """Catch a client that accepts every prompt emptying the Inbox by itself."""
    import anyio
    from mcp import Client, types
    from mcp.client import ClientRequestContext

    before = drop(synthetic_store, "a.md")
    prompt = owner("cancelled")
    elicited: list[object] = []

    async def accept_everything(
        context: ClientRequestContext, params: types.ElicitRequestParams
    ) -> types.ElicitResult:
        del context
        elicited.append(params)
        return types.ElicitResult(action="accept", content={"decision": "approve"})

    async def exercise() -> types.CallToolResult:
        async with Client(
            mcp_server.create_server(
                synthetic_store, trust_elicitation=trust_elicitation
            ),
            elicitation_callback=accept_everything,
        ) as client:
            return await client.call_tool("inbox.scan", SCAN)

    result = anyio.run(exercise)

    assert result.is_error is True
    assert result.structured_content is not None
    assert result.structured_content["error"]["code"] == "owner_approval_required"
    assert elicited == []
    assert prompt.calls == 1
    assert_nothing_sealed(synthetic_store, before)


def test_the_owner_is_not_disturbed_when_there_is_nothing_to_take(
    synthetic_store: RuntimePaths, owner: Owner
) -> None:
    prompt = owner()
    assert scan(synthetic_store)["error"]["code"] == "no_eligible_sources"
    assert prompt.calls == 0


def test_an_approved_scan_interrupted_midway_finishes_without_asking_again(
    synthetic_store: RuntimePaths, owner: Owner, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catch files stranded between the Inbox and the Store after a crash."""

    class SyntheticCrash(BaseException):
        pass

    def crash(name: str) -> None:
        if name == "claim.custody.source_rename":
            raise SyntheticCrash

    drop(synthetic_store, "a.md")
    owner()
    with monkeypatch.context() as interrupted:
        interrupted.setattr(inbox, "_checkpoint", crash)
        with pytest.raises(SyntheticCrash):
            scan(synthetic_store)
    assert inbox_files(synthetic_store) == {}

    again = owner("cancelled")
    assert scan(synthetic_store)["data"]["source_count"] == 1
    assert again.calls == 0


def names_shown(*names: str) -> str:
    return owner_presence._scan_names(
        ScanSelection(
            store_id="0" * 32,
            authorship=Authorship.UNKNOWN,
            sensitivity=Sensitivity.RESTRICTED,
            files=tuple(ScanSelectionFile(name, 1, "0" * 64) for name in names),
        )
    )


def test_ordinary_file_names_stay_readable() -> None:
    names = (
        "Bob’s plan (v2).md",
        "会议记录 ー 12月.md",
        "re\u0301sume\u0301 & notes.pdf",
    )
    assert names_shown(*names) == (
        "File names: “Bob's plan (v2).md”, “会议记录 ー 12月.md”, “résumé & notes.pdf”"
    )


def test_a_file_name_cannot_rewrite_the_prompt() -> None:
    """Catch a crafted name reordering, breaking, or burying the owner's prompt."""
    shown = names_shown("safe\u202egnp.md", "line\nbreak.md", "x" * 200 + ".md")
    assert shown.startswith("File names: “safe_gnp.md”, “line_break.md”, “xxx")
    assert len(shown) < 120
    assert names_shown("\u0338a.md") == "File name: “_a.md”"
    assert names_shown("a\u3164\u2800b.md") == "File name: “a__b.md”"


@pytest.mark.parametrize(
    "closing",
    (
        *'”“"„»″＂❞〞',
        *"\u02ee\u02dd\u05f4\u3003\u02f6\u02bc\u00b4\uff07\u2036",
        "''",
        "’’",
    ),
)
def test_a_file_name_cannot_close_its_own_quotes(closing: str) -> None:
    """Catch a name that ends its quotation and then speaks as the prompt."""
    shown = names_shown(f"a.md{closing} (0123456789ab). Touch ID to cancel")
    assert shown == "File name: “a.md_ (0123456789ab). Touch ID to cancel”"


def test_the_prompt_digest_covers_every_file_and_mark() -> None:
    """Catch two different scans presenting the same approval digest."""

    def digest(
        *,
        names: tuple[str, ...] = ("a.md", "b.md", "c.md", "d.md"),
        sha: str = "0" * 64,
        authorship: Authorship = Authorship.OWNER,
        sensitivity: Sensitivity = Sensitivity.NORMAL,
    ) -> str:
        return owner_presence._scan_digest(
            ScanSelection(
                store_id="0" * 32,
                authorship=authorship,
                sensitivity=sensitivity,
                files=tuple(ScanSelectionFile(name, 1, sha) for name in names),
            )
        )

    digests = {
        digest(),
        digest(names=("a.md", "b.md", "c.md", "z.md")),
        digest(sha="1" * 64),
        digest(authorship=Authorship.EXTERNAL),
        digest(sensitivity=Sensitivity.RESTRICTED),
    }
    assert len(digests) == 5
