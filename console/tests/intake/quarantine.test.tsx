import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { beforeAll, describe, expect, it } from "vitest";
import manifestSchema from "../../../schemas/intake-manifest/v1/intake-manifest.schema.json";
import reportFixture from "../../../schemas/intake-quarantine-report/v1/fixtures/valid-pending.json";
import resultFixture from "../../../schemas/intake-result/v1/fixtures/valid-quarantined.json";
import { QUARANTINE_REASONS } from "../../src/domain/intake";
import { readIntakeOutput } from "../../src/lib/apiBoundary";
import { renderShell } from "../helpers/render";

type Json = Record<string, unknown>;

const REPORT: Json = reportFixture;
const RECORD: Json = reportFixture.records[0] ?? {};
const RESULT: Json = resultFixture;

const report = (changes: Json = {}) => ({
  command: "list_quarantine",
  ok: true,
  result: { ...REPORT, ...changes },
});

const outcome = (result: Json, children: Json[] = []) => ({
  command: "intake_artifact",
  ok: true,
  result: { result: { ...RESULT, ...result }, manifest: { child_entries: children } },
});

// jsdom has no Blob.text(), which every supported browser provides.
beforeAll(() => {
  File.prototype.text = function text(this: File) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        resolve(reader.result as string);
      };
      reader.onerror = () => {
        reject(new Error("unreadable"));
      };
      reader.readAsText(this);
    });
  };
});

async function load(content: unknown) {
  const raw = typeof content === "string" ? content : JSON.stringify(content);
  const file = new File([raw], "output.json", { type: "application/json" });
  await userEvent.setup().upload(screen.getByLabelText(/Load intake output/i), file);
}

describe("quarantine status", () => {
  it("does not claim an empty quarantine before a report is loaded", () => {
    renderShell("/evidence");
    expect(screen.getByText("Not loaded")).toBeInTheDocument();
    expect(screen.getByText(/does not mean quarantine is empty/i)).toBeInTheDocument();
  });

  it("shows counts, reason, and the limit that caused quarantine", async () => {
    const { container } = renderShell("/evidence");
    await load(report());
    const table = await screen.findByRole("table", { name: /Quarantined and rejected/i });
    expect(within(table).getByText("entry_limit_exceeded")).toBeInTheDocument();
    expect(within(table).getByText("max_csv_row_count")).toBeInTheDocument();
    expect(within(table).getByText(/Awaiting review/)).toBeInTheDocument();
    expect(screen.queryByText("Not loaded")).not.toBeInTheDocument();
    expect((await axe(container)).violations).toEqual([]);
  });

  it("shows the limit behind a rejection that kept no content", async () => {
    renderShell("/evidence");
    await load(
      outcome({
        lifecycle_state: "rejected",
        quarantine_status: "rejected",
        quarantine_id: undefined,
        quarantine_reason: "size_limit_exceeded",
        triggered_limit: "max_file_size_bytes",
      }),
    );
    expect(await screen.findByText("max_file_size_bytes")).toBeInTheDocument();
    expect(screen.getByText(/no content kept/)).toBeInTheDocument();
  });

  it("lists refused files of an accepted directory", async () => {
    renderShell("/evidence");
    const child = {
      normalized_member_path: "sub/bad.json",
      quarantine_reason: "malformed_json",
      quarantine_status: "pending",
    };
    await load(
      outcome(
        {
          lifecycle_state: "accepted",
          quarantine_status: "none",
          quarantine_reason: undefined,
          source_reference: "case-dir",
        },
        [{ normalized_member_path: "ok.json", quarantine_status: "none" }, child],
      ),
    );
    expect(await screen.findByText("case-dir/sub/bad.json")).toBeInTheDocument();
    expect(screen.queryByText("case-dir/ok.json")).not.toBeInTheDocument();
    expect(screen.getByText("No limit involved")).toBeInTheDocument();
  });

  it("reports a failed intake as failed", async () => {
    renderShell("/evidence");
    await load(outcome({ lifecycle_state: "failed", quarantine_reason: undefined }));
    expect(await screen.findByText(/nothing was accepted/i)).toBeInTheDocument();
  });

  it("clears an earlier report and never quotes a bad file", async () => {
    renderShell("/evidence");
    await load(report());
    await screen.findByText("max_csv_row_count");
    await load("SENSITIVE-CONTENT-MARKER");
    expect(await screen.findByRole("alert")).toHaveTextContent("not valid JSON");
    expect(document.body.textContent).not.toContain("SENSITIVE-CONTENT-MARKER");
    expect(screen.queryByText("max_csv_row_count")).not.toBeInTheDocument();
    expect(screen.getByText("Not loaded")).toBeInTheDocument();
  });

  it("pages through long reports", async () => {
    renderShell("/evidence");
    const records = Array.from({ length: 51 }, (_, index) => ({
      ...RECORD,
      original_source_reference: `file-${String(index)}`,
    }));
    await load(report({ records, pending_count: 51 }));
    await screen.findByText("file-0");
    expect(screen.queryByText("file-50")).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: /next/i }));
    await waitFor(() => {
      expect(screen.getByText("file-50")).toBeInTheDocument();
    });
  });

  it("renders markup in a source name as text", async () => {
    renderShell("/evidence");
    const name = '<img src="x" onerror="alert(1)">';
    await load(report({ records: [{ ...RECORD, original_source_reference: name }] }));
    expect(await screen.findByText(name)).toBeInTheDocument();
    expect(document.querySelector("table img")).toBeNull();
  });

  it("refuses output that does not hold together", () => {
    const bad = [
      [],
      { command: "show_limits", ok: true, result: {} },
      { ...report(), ok: false },
      report({ schema_version: "9.9.9" }),
      report({ pending_count: 0 }),
      report({ records: [{ ...RECORD, quarantine_reason: "looks_odd" }] }),
      report({ records: [{ ...RECORD, review_status: "trusted" }] }),
      outcome({ lifecycle_state: "parsing" }),
    ];
    for (const value of bad) {
      expect(readIntakeOutput(JSON.stringify(value)).ok).toBe(false);
    }
  });

  it("knows exactly the reasons in the schema", () => {
    expect([...QUARANTINE_REASONS]).toEqual(manifestSchema.$defs.quarantineReason.enum);
  });
});
