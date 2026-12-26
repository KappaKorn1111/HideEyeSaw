import { Link } from "react-router-dom";
import { DEFAULT_ROUTE_PATH } from "../../navigation/routes";

export interface NotFoundStateProps {
  readonly what?: string;
}

export function NotFoundState({ what = "That page or record" }: NotFoundStateProps) {
  return (
    <div className="hes-state hes-state--not-found" data-state="not-found" role="status">
      <h2 className="hes-state__title">Not found</h2>
      <p className="hes-state__body">
        {what} could not be found in HideEyeSaw. The route may be incorrect or the record
        may have been archived.
      </p>
      <div className="hes-state__action">
        <Link className="hes-button hes-button--primary" to={DEFAULT_ROUTE_PATH}>
          Go to Analysis
        </Link>
      </div>
    </div>
  );
}
