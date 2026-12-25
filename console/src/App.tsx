import {
  DEFENSIVE_BOUNDARIES,
  FORTRESS_GATES,
  OPERATING_LOOP,
  buildConsoleSnapshot,
  isHighImpactStage,
  type OperatingLoopState,
} from "./domain";

const INITIAL_LOOP: OperatingLoopState = {
  currentStage: "Review",
  status: "awaiting_approval",
  jobId: "job-demo-001",
};

export function App() {
  const snapshot = buildConsoleSnapshot(INITIAL_LOOP);

  return (
    <div className="app-shell">
      <header className="hero">
        <p className="eyebrow">Defensive operator console</p>
        <h1>{snapshot.productName}</h1>
        <p className="lede">
          Local-first malware research, forensic analysis, firmware engineering, and
          secure-update validation — with Fortress gates and human approval for
          high-impact actions.
        </p>
      </header>

      <main className="grid">
        <section aria-labelledby="boundaries-heading">
          <h2 id="boundaries-heading">Defensive boundaries</h2>
          <ul>
            {DEFENSIVE_BOUNDARIES.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="loop-heading">
          <h2 id="loop-heading">Operating loop</h2>
          <p>
            Job <code>{snapshot.loop.jobId}</code> · status{" "}
            <strong>{snapshot.loop.status}</strong>
          </p>
          <ol className="loop">
            {OPERATING_LOOP.map((stage) => {
              const active = stage === snapshot.loop.currentStage;
              return (
                <li
                  key={stage}
                  className={[
                    active ? "active" : "",
                    isHighImpactStage(stage) ? "high-impact" : "",
                  ]
                    .filter(Boolean)
                    .join(" ")}
                >
                  {stage}
                  {isHighImpactStage(stage) ? " (approval gated)" : ""}
                </li>
              );
            })}
          </ol>
        </section>

        <section aria-labelledby="fortress-heading">
          <h2 id="fortress-heading">Fortress gate summary</h2>
          <p>
            Enforcing {String(snapshot.fortress.enforcedGates)}/
            {String(snapshot.fortress.totalGates)} gates. Failures are release-blocking.
          </p>
          <ul>
            {FORTRESS_GATES.map((gate) => (
              <li key={gate}>{gate}</li>
            ))}
          </ul>
        </section>
      </main>
    </div>
  );
}
