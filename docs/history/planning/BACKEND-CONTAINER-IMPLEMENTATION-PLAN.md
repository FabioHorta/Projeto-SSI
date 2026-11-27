# Backend container preparation plan

> Historical reasoning/evidence retained on 2026-11-27. This is not current operational guidance; use the [documentation index](../../README.md).

Approved design: [BACKEND-CONTAINER-DESIGN.md](BACKEND-CONTAINER-DESIGN.md), confirmed by Fabio on 2026-11-26. Execute in the existing workspace; no build, deployment, secret generation, commits or changes to Matilde's shared modules.

- [x] Write failing tests for missing source, strict runtime-file inputs, restricted endpoints/identities, readable valid public CAs and runtime-only AppRole profile.
- [x] Implement stdlib startup/build guards without a second Settings class, DB engine or FastAPI app. Runtime secrets come from a read-only file, not image layers or Compose interpolation. Guard/config-import validation errors are redacted; complete application/Uvicorn logging requires later review.
- [x] Add pinned Python image Dockerfile, narrow explicit build copies and deny-by-default Docker context; add opt-in local Compose profile with the approved user, limits, tmpfs, networks and individual mounts.
- [x] Test the resolved configuration offline with synthetic inputs; verify startup refuses the current incomplete source. No Docker build or backend start.
- [x] Review the code, update team handover/status and AI usage with actual results and remaining blockers.

Review focus: absent shared source; unsafe/root credentials; duplicate/unknown runtime fields; accidental provisioner profile; missing/invalid CA; startup logging secrets; accidental public port or whole secrets-directory mount. Success of these checks does not establish real API readiness.

Recorded outcome: 5 guard tests and 3 deployment-boundary tests passed; combined Compose validated with placeholders. Current source-only check correctly refuses incomplete source. Focused read-only AI review found no critical/important defects, without independent execution. No image build/start, secret generation or shared-module change.
