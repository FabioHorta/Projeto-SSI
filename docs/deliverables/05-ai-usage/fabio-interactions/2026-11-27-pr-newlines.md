# PR declaration newline compatibility fix

Date: 2026-11-27. AI user: Fabio. Human review pending.

## Report and diagnosis

Fabio supplied the failing AI declaration check, Matilde's declaration text, screenshots and the PR #2 URL. An initial escaped-hyphen hypothesis was withdrawn when Fabio clarified that WhatsApp had changed the visual presentation. The assistant did not ask Matilde to make untrue AI-use declarations or disable checks.

Read-only inspection of the actual GitHub PR through its official API used the existing Git authentication in memory, without displaying or writing credentials. The body contains 13 CRLF line endings. The exact current validator rejected it; the same body passed with only CRLF changed to LF. This reproduces a validator bug, not a missing declaration field.

## Correction and evidence

Added a valid-CRLF regression test, observed its failure, then normalised CRLF immediately after reading the JSON body in the trusted inline validator. Added negative CRLF fixtures for duplicate author fields, unresolved Yes/No and unchecked confirmation. All original identity, disclosure, record-link, human-review and confirmation rules are retained. No PR source checkout, permission or event change was introduced.

The fix must reach the GitHub base branch before a newly edited PR event can use it; a local commit does not fix existing remote runs. The assistant did not edit Matilde's PR, submit its declaration, push changes or trigger a remote rerun. PR statements remain the contributor's responsibility. The screenshot's Copilot activity was flagged for factual clarification, without assuming it produced code or attributing authorship.

Exact test outcomes are available from the local validation for this change; the new full security suite contains 25 tests (24 passing, one Windows symlink-privilege skip when run on this host). This is automated evidence, not an independent human endorsement.
