# HideEyeSaw Approval Workflow

High-impact actions may return `pending_approval` instead of allow.

## States

`not_required`, `requested`, `pending`, `approved`, `rejected`, `expired`, `cancelled`, `executed`, `failed`

## Binding rules

- Bound to exact `request_id`, action, resource id, resource state hash, and scope
- Expires
- Single-use unless policy sets `reuse_allowed`
- Not transferable between subjects
- Requester cannot approve their own request
- AI agents cannot approve
- Service identities cannot approve human-only actions
- Rejected approvals cannot be reused
- Resource, action, or scope changes invalidate the approval
- Two-person approval when policy sets `two_person`

## High-risk examples

`evidence.export`, `evidence.delete`, `evidence.seal`, policy activation/revocation, `update.sign`, `update.install`, `device.release`, `device.revoke`, `job.execute`, administrative permission changes
