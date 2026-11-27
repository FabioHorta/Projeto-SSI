# Reasoning history

This folder retains earlier proposals, decisions, source artifacts, implementation plans and dated reviews. It explains how the project reached its current choices. It is not a second set of active operational instructions.

## Evolution of the work

1. **Initial architecture:** [original decisions](architecture/decisoes.docx) and the original JPEG materials in `architecture/` capture earlier reasoning. Original artifact names/content are preserved; their filenames do not establish a reliable chronological order.
2. **Consolidation:** [Benedita's consolidated decisions](architecture/Decisoes_Consolidadas.docx) brought encryption, key protection, sharing, deletion, authentication and audit together. Later accepted amendments supersede its candidate/old wording where documented.
3. **Team decisions:** [Sprint 01 meeting record](meetings/SPRINT-01-MEETING-NOTES.md) records approvals and earlier proposals. The current accepted technical baseline is maintained in [DECISIONS.md](../architecture/DECISIONS.md), not recreated from an older plan.
4. **Implementation reasoning:** `planning/` contains deployment proposals, parameter/design reviews and implementation plans. Several record completed preparation only, not deployment or integrated functionality. Follow the current component runbooks for operation.
5. **Evidence snapshots:** `reviews/` contains dated code/branch/handover observations. They describe the commits/state inspected then; later source integration does not retroactively change those observations.

## Navigation

- Current architecture and reports: [documentation index](../README.md).
- Current source integration and next steps: [integration status](../sprints/CURRENT-INTEGRATION.md).
- AI usage records remain under [deliverable 5](../deliverables/05-ai-usage/REPORT.md), with human-review status intact.

Historical content is kept because it explains choices, corrections and limitations. Do not copy an old callback, provider candidate, port, credential policy or status into current code without checking its replacement. This reorganisation does not authorise any historical deployment command.
