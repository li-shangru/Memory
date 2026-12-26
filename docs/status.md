# Status

The current source version is v1.14.0. The [acceptance receipt](acceptance/v1.14.0-acceptance.md)
records what was checked for the public release. No installation is part of it.

## Version 1.14.0

Version 1.13.0 and earlier do not keep two things their documentation implies:

- **Asked.** In 1.13.0 and earlier, a connected agent could seal the Inbox without
  the owner being asked. Sealing removes the files from the Inbox and cannot be
  undone. Each scan an agent starts now waits for macOS owner presence, and
  declining it leaves every file in place. Sources sealed earlier are unaffected.
- **Told.** In 1.13.0 and earlier, only the documentation said that a connected
  client can read everything and may send it to its AI provider. `memory mcp config`
  now says it before it prints the entry.

The owner UI is redrawn on Design 2.0.0, in light and dark, with its typeface bundled:

- A review shows what was said beside what would be kept, and names the files it came
  from. Version 1.13.0 and earlier named its sources by number.
- A sensitive or restricted memory says so before its statement, in the list, on its own
  page, in a review and at the approval. Version 1.13.0 and earlier used a small label.
- The browser tab shows Memory's icon, bundled with the other assets.
- What a review, an approval or an MCP tool does is unchanged by the new look.

Dependencies with known security problems:

- opentelemetry-api moves from 1.45.1 to 1.45.2, which fixes CVE-2026-126360, a denial of
  service through a crafted trace header. The lockfile of 1.13.0 holds the affected version.
- pypdf moves from 6.21.2 to 7.4.2, which clears eight findings about crafted PDF files that
  use too much memory or time. Only the tests use it; Memory does not ship it.
- Pillow 13.0.0 has one open finding, CVE-2026-137940, and no fixed version exists yet: a
  crafted image can crash a process that divides with ImageMath. Memory never uses ImageMath.

What behaves differently:

- An agent can no longer process the Inbox while nobody is at the Mac. The call
  returns `owner_approval_required` after about two minutes, and can outlast a
  client's own timeout while the prompt is open.
- `memory mcp config` also writes to stderr. Standard output is unchanged.
- The MCP contract digest changed with the `inbox.scan` description.
- A staged-intake batch whose scan is declined stays in the Inbox and keeps its
  transaction open until the owner approves a scan of it.
- The packaged Skill and the staged-intake companion changed. Update an installed Skill
  with `memory skill install`, and an installed companion with
  `tools/staged_memory_intake_sync.py install`.

See the [decision](decisions/2026-12-23-inbox-scan-approval.md).

Open:

- [Local delivery](local-delivery.md#gates-and-artifacts) of 1.14.0 refuses over an
  installation with opentelemetry-api 1.45.1 or older, because it keeps every installed
  dependency version. That one step needs a reviewed transition first.
- A staged-intake batch can get stuck when the client gives up before the owner answers
  the prompt and the owner then declines: the companion may neither scan again nor cancel.
  No file is lost.

The standard documentation entry points were added on 25 Nov 2026.
