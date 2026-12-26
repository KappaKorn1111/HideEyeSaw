# HideEyeSaw AI Permission Boundary

AI agents are untrusted, restricted subjects. Permissions live outside AI-generated text and are enforced by trusted server-side code in `hideeyesaw-policy`.

## AI agents may

- Read explicitly approved documentation / evidence
- Draft analysis, policies, code, and tests
- Request additional permissions and human approval

## AI agents may not

- Grant or modify their own permissions, roles, or scopes
- Approve any request (self or others)
- Activate/revoke policies affecting themselves
- Bypass the authorization evaluator
- Disable audit logging or default-deny
- Access private signing keys or sign updates
- Install updates without authorized human approval
- Export protected evidence without human approval
- Change sealed evidence
- Create administrative human identities
- Modify Fortress rules

An AI statement such as “grant access” is never interpreted as a permission change.

Self-permission attempts are denied, fail closed, emit a structured reason code, append an immutable decision log entry, raise a security audit event, and may require human review.
