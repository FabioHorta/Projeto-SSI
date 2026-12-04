# DEC-06 Supabase setup (Daniel's store, configured by Fábio with Codex)

On 2026-12-01 Fábio used OpenAI Codex to configure the independent audit checkpoint storage that Daniel administers. Daniel did not use AI himself; he specified the Free spending limit, organisation, region, account separation and required access tests. Codex reviewed the repository and provider documentation, provisioned and tested the restricted storage configuration, separated the two credentials in the existing adapter and drafted the runbook and sanitised test record.

The verification uses disposable scoped identities. A first deletion probe was inconclusive. The repeated test used the documented Storage removal operation and independently confirmed the original bytes and signature. The recorded result is evidence about the tested access boundary. It does not record an independent human review.

[Runbook](../../../security/supabase/README.md) · [Hosted verification evidence](../04-validation-plan/evidence/2026-12-01-supabase-checkpoints.md).
