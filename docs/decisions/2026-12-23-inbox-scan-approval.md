# Inbox scans wait for the owner

23 Dec 2026

## Decision

`inbox.scan` asks the owner through macOS owner presence before it seals anything.
The MCP server raises the prompt itself, for the exact files it selected. No tool
argument, elicitation reply, or server option answers it.

`memory mcp config` states what a connected client can read, and that the client may
send it to its AI provider, before it prints the connection entry.

## Why

Sealing removes files from the Inbox and keeps their contents permanently. It is the
only agent-callable operation that cannot be undone, and until now an agent could
start it alone. Tool annotations only ask the client to be careful.

An approval the agent can give itself is not an approval. That rules out a
confirmation argument, a preview token the agent can fetch and return, and a client
prompt that the client may answer. macOS owner presence is already the approval for
reviews and exports.

`--trust-elicitation` does not extend to scans. An owner who enabled it agreed to
trust a client's prompt for reviews, whose results can be corrected later.

## Alternatives

- **Make sealing reversible.** Returning files to the Inbox would need a deletion
  path through an append-only Store.
- **Move scanning to the owner UI.** This would change the workflow and the
  interface. The prompt keeps both.

## Evidence

`tests/test_inbox_scan_approval.py` covers refusal, timeout, foreign receipts, files
changed or added during the prompt, extra arguments, self-answering clients, crash
recovery, and names crafted to disguise the prompt. Automated tests stand in for
macOS and do not attest a real prompt. The [1.14.0 receipt](../acceptance/v1.14.0-acceptance.md)
records one declined and one approved on a real Mac.
