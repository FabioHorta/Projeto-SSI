# AI slides (draft for Benedita's deck)

Owner: Fábio (prepared with Claude Code). Benedita places these three slides into the deck in the order given by
assignment section 1.5. Text on each slide is kept short; the speaker notes carry the detail. Everything here
comes from Deliverable 5; if a row there changes, change it here too.

Pending before use: Fábio and Benedita confirm the rows of report 5, sections 5.1 and 5.2.

---

## Slide 2: Generative AI usage declaration

**On the slide**

- Generative AI was used in this project, as the assignment allows.
- **Who:** Benedita and Fábio used AI and lead the product-quality justification. Daniel used Codex for drafting, comparing evidence and preparing his critical analysis. The group still has to confirm which rule applied to Daniel's use.
- **Tools:**
  - Fábio: OpenAI Codex and Claude Code (Anthropic, Claude Opus 5.5).
  - Benedita and Daniel: OpenAI Codex, with the respective contributions listed in Deliverable 5.
- **For:** infrastructure and integration code, tests, contracts, review support and drafting the reports.
- **Roles and decisions:** Daniel continues to contribute as an attacker and critical reviewer. Daniel confirmed his two decisions on 2026-12-01 after AI-assisted preparation.
- Declared in every deliverable except (v), and in this presentation.

**Speaker notes**

Deliverable 5 records the prompts, outputs, confirmed decisions and outstanding human reviews. Daniel confirmed both decisions recorded under his name. His supporting comparison was prepared with AI assistance.

---

## Slide 4: Element (v), prompts and results

**On the slide**

| Main prompt (area) | What the AI produced | Human outcome |
| --- | --- | --- |
| Storage adapter and least privilege | Storage adapter, restricted runtime identities | Accepted after tests and a fix |
| Upload coordination and recovery | Truthful pending/failure states | Accepted |
| Backend completion | OIDC, trusted keys, encrypted persistence | Accepted after review |
| Owner-only schemas and permissions (Benedita) | Closed schemas, fail-closed checks | Accepted |
| Anonymity vs. traceability, gap analysis, lifecycle workers, E2E | Analysis, deletion and envelope workers, real-service tests | Partly accepted; Shamir removal reversed |

**Speaker notes**

These are the main prompts, reported in proportion to their use, as the assignment asks. Each record states the
prompt, a summary of the answer and what humans changed. Evidence: 25 of 25 end-to-end checks and all automated suites
passed on 2026-11-30.

---

## Slide 10: Choices and changes to chatbot suggestions

**On the slide**

| The AI suggested | We decided | Why |
| --- | --- | --- |
| Remove the custom Shamir module as unused | **Reversed** | Threshold sharing is required by the assignment |
| A full codebase refactor | **Stopped** after the inventory | The design documents are what is graded |
| An extra database index | **Rejected** | Measured 0.2–0.3 ms with the existing index |
| Use the project OpenBao for the deletion tests | **Changed** to an isolated demo instance | Real unseal shares must not be handled |
| AI builds the browser frontend | **Rejected** | It is Chloe's responsibility |
| Commit with the secret scanner disabled | **Blocked** and redone with it enabled | Secret scanning must not be bypassed |

**Speaker notes**

The main lesson is that the AI optimised for the immediate request. For example, it removed "unused" code without
checking the requirements. Human review caught it because the reviewers knew the assignment and who owned the code.
Full list: report 5, section 5.1.
