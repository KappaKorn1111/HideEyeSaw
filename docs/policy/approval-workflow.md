# HideEyeSaw Approval Workflow

An operation that needs approval fails with an `approval_id`. Someone else approves it, and the requester repeats the same operation with that id.

## Actions that always need approval

These need one even when the matching policy is a plain allow:

`evidence.export`, `evidence.delete`, `evidence.seal`, `evidence.release`, `case.export`, `decision_log.export`, `policy.activate`, `policy.suspend`, `policy.revoke`, `policy.rollback`, `user.assign_scope`, `user.revoke_scope`, `user.disable`, `vault.configure`, `update.sign`, `update.install`, `update.revoke`, `device.release`, `device.revoke`, `job.execute`

A policy can require approval for any other action.

## Who may decide

- The approver needs `approval.decide`, which the baseline gives to reviewers and administrators
- If the resource belongs to a case, the approver must be a member of that case
- Requesters cannot approve their own requests. Trying closes the request.
- AI agents and service identities cannot approve
- A policy that sets `two_person` needs two different approvers
- Only the requester can cancel a request

## What an approval covers

An approval is bound to the requester, action, resource, resource state, policy version and the operation's parameters, such as the export destination, the justification, or the roles being granted. Changing any of them voids it.

It expires after one hour unless the policy sets `ttl_seconds`, and it works once unless the policy sets `reuse_allowed`. Approvals are stored in the authorization database, so they survive restarts, and simultaneous attempts cannot both use one.

## States

`not_required`, `requested`, `pending`, `approved`, `rejected`, `expired`, `cancelled`, `executed`, `failed`

## Job gates

Remediate, Update and Recover each need their own decision under `job.approve`. The decision is made on the job itself, by a reviewer of the job's case who did not create the job.
