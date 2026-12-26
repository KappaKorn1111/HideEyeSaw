/** HideEyeSaw policy authorization supporting types (Prompt 07). */

export type SubjectType =
  | "human_user"
  | "service_identity"
  | "scheduled_job"
  | "background_worker"
  | "ai_agent"
  | "system_process";

export type DecisionEffect = "allow" | "deny" | "pending_approval" | "error_denied";

export type ApprovalState =
  | "not_required"
  | "requested"
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "cancelled"
  | "executed"
  | "failed";

export type EnforcementPoint =
  | "console"
  | "api"
  | "cli"
  | "background_job"
  | "scheduled_job"
  | "service"
  | "ai_agent"
  | "database_service"
  | "update_workflow"
  | "vault"
  | "intake"
  | "policy_engine";

/** Console display posture for authorization (never authoritative). */
export interface AuthorizationPosture {
  readonly deny_by_default: true;
  readonly server_side_authoritative: true;
  readonly ai_self_permission_forbidden: true;
}

export const AUTHORIZATION_POSTURE: AuthorizationPosture = {
  deny_by_default: true,
  server_side_authoritative: true,
  ai_self_permission_forbidden: true,
};
