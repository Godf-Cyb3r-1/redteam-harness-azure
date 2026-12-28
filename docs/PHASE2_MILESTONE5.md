# Phase 2 Milestone 5 — Deep Application Understanding & Security Relationship Discovery

## Implemented
- `app/relationships.py`: relationship discovery (identity→operation invoked, cross-tenant/own-tenant observed responses, frontend→backend calls, resource path hierarchy child_of inferred); browser+network workflow mining (`mine_browser_workflows` from UI/network sequences with provenance mined:browser+network); authorization model (`build_authorization_model`: documented allowedRoles → role/permission grants; observed denials; unknown policies never inferred from success); advanced differentials across identities; source-to-runtime correlation (`correlate_source_runtime` with source nodes/edges, runtime tenant/anonymous guard violations, traceable investigations); context-gap analysis groups exact missing evidence.
- Migration v5: browser sequence/UI/route fields in `app_interactions`.
- Verification impact models (`app/investigation_executor.py`): unauthorized_data_exposure markers, invalid_workflow_transition pre/post comparison, tenant/ownership boundary checks, unauthorized_access fallback with caller-tenant evidence; non-2xx data exposure can confirm, mismatch without impact is inconclusive.
- Plan generator emits impact models for auth/workflow plans.
- API endpoints: browser steps, browser workflow mining, relationship discovery, authorization model, differentials, source-runtime correlation, context-gap analysis.

## Tests
- `pytest tests/test_intelligence.py tests/test_relationships.py -q`: 12 passed.
- Benchmark v5 (synthetic lab only): 36 hypotheses, 8 automatic plans + 1 manual control, 9 executed, 7 auto-confirmed (5 classification + mined JSON ticket workflow + browser-mined cart checkout workflow + source/runtime report leak = 7 incl. see report), 1 auto-rejected secure control, 1 manual-rejected control, recall 1.0; mined 2 JSON +1 browser workflows; 8 context tasks executed/resolved; context-gap analysis: 27 blocked grouped (20 role/tenant policy, 4 workflow state model, 2 observed-success policy, 1 operation/identity context).

## Limits
- Browser workflow mining uses recorded browser/network steps + ui_state; no live CDP automation hook yet.
- Role/tenant policy still requires documented roles/ACL; 20 blocked hypotheses remain explicitly policy-unknown (not forced into plans).
- Context gap analysis reports missing evidence; identity_policy tasks are marked unavailable unless policy evidence exists.
- Synthetic lab only; no mature-app/competitor evidence. Production deploy attempted/checked separately.
