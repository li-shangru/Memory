# Status

The current source version is v1.13.0. The [acceptance receipt](acceptance/v1.13.0-acceptance.md)
records the public release and the verified local installation.

## Unreleased

Version 1.13.0 and earlier do not keep two things their documentation implies.
The next release note must name those versions.

- **Asked.** In 1.13.0 and earlier, a connected agent could seal the Inbox without
  the owner being asked. Sealing removes the files from the Inbox and cannot be
  undone. Each scan an agent starts now waits for macOS owner presence, and
  declining it leaves every file in place. Sources sealed earlier are unaffected.
- **Told.** In 1.13.0 and earlier, only the documentation said that a connected
  client can read everything and may send it to its AI provider. `memory mcp config`
  now says it before it prints the entry.

What behaves differently:

- An agent can no longer process the Inbox while nobody is at the Mac. The call
  returns `owner_approval_required` after about two minutes, and can outlast a
  client's own timeout while the prompt is open.
- `memory mcp config` also writes to stderr. Standard output is unchanged.
- The MCP contract digest changed with the `inbox.scan` description.
- The owner UI's browser tab shows Memory's icon, bundled with the other assets.
- A staged-intake batch whose scan is declined stays in the Inbox and keeps its
  transaction open until the owner approves a scan of it.
- The packaged Skill and the staged-intake companion changed. Update installed
  copies with `memory skill install` or the delivery script.

Before the next release: approve and decline one scan on a real Mac, from a connected
client. Automated tests stand in for the macOS prompt, so nobody has seen it yet.

See the [decision](decisions/2026-12-23-inbox-scan-approval.md).

The standard documentation entry points were added on 25 Nov 2026.
