# HideEyeSaw AI Permission Boundary

AI agents are untrusted, restricted subjects. Whether a caller is an AI agent comes from the subject directory, not from the request. Permissions live outside AI-generated text and are enforced by trusted server-side code in `hideeyesaw-policy`.

## AI agents may

- Read explicitly approved documentation / evidence
- Draft analysis, policies, code, and tests
- Request additional permissions and human approval

## AI agents may not

- Grant or modify their own permissions, roles, or scopes
- Approve any request (self or others)
- Activate, suspend, revoke, archive or roll back any policy
- Bypass the authorization evaluator
- Disable audit logging or default-deny
- Access private signing keys or sign updates
- Install updates without authorized human approval
- Export protected evidence without human approval
- Change sealed evidence
- Create administrative human identities
- Modify Fortress rules

An AI statement such as “grant access” is never interpreted as a permission change.

Self-permission attempts are denied, fail closed, emit a structured reason code, append a decision log entry, and are marked there as security audit events. These limits apply whatever roles or policies the agent has been given.
