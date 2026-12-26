import { NotFoundState } from "../components/ui/NotFoundState";
import { PageFrame } from "./PageFrame";

export function NotFoundPage() {
  return (
    <PageFrame
      title="Page not found"
      description="The requested HideEyeSaw console route does not exist."
    >
      <NotFoundState what="That console route" />
    </PageFrame>
  );
}
