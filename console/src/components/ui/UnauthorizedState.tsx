import { Link } from "react-router-dom";
import { DEFAULT_ROUTE_PATH } from "../../navigation/routes";

export interface UnauthorizedStateProps {
  readonly resourceLabel?: string;
}

export function UnauthorizedState({
  resourceLabel = "this resource",
}: UnauthorizedStateProps) {
  return (
    <div
      className="hes-state hes-state--unauthorized"
      data-state="unauthorized"
      role="status"
    >
      <h2 className="hes-state__title">Permission required</h2>
      <p className="hes-state__body">
        You do not have permission to view {resourceLabel}. Protected data is not shown.
        Contact an authorized HideEyeSaw operator if access is required.
      </p>
      <div className="hes-state__action">
        <Link className="hes-button hes-button--secondary" to={DEFAULT_ROUTE_PATH}>
          Return to Analysis
        </Link>
      </div>
    </div>
  );
}
