import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "@/api/client";
import { fetchReport, type ReportProgress } from "@/api/endpoints";
import { progressText } from "@/lib/reportProgress";

const progress = (over: Partial<ReportProgress>): ReportProgress => ({
  format: "manifest",
  state: "rendering",
  rendering: "pdf",
  rendered: 6,
  total: 10,
  elapsed_seconds: 12.4,
  ...over,
});

describe("A report the server is still rendering", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("is asked for again until it is ready, telling how far it is", async () => {
    const answers = [
      new Response(JSON.stringify(progress({ rendered: 0, rendering: "html" })), { status: 202 }),
      new Response(JSON.stringify(progress({})), { status: 202 }),
      new Response("{}", { status: 200, headers: { "Content-Disposition": 'attachment; filename="m.json"' } }),
    ];
    const request = vi.spyOn(api, "request").mockImplementation(() => Promise.resolve(answers.shift() as unknown));
    const seen: number[] = [];
    const done = fetchReport("scn_1", "manifest", (p) => seen.push(p.rendered));
    await vi.advanceTimersByTimeAsync(5000);
    expect((await done).filename).toBe("m.json");
    expect(seen).toEqual([0, 6]);
    expect(request).toHaveBeenCalledTimes(3);
    // Short requests: the server answers with the progress instead of keeping the browser waiting.
    expect(request.mock.calls[0]?.[2]?.wait).toBeLessThanOrEqual(5);
  });

  it("says what is being done", () => {
    expect(progressText(progress({}))).toBe("Rendering PDF for the integrity manifest, 7 of 9 formats (12 s).");
    expect(progressText(progress({ rendering: "manifest" }))).toBe("Hashing the reports into the integrity manifest (12 s).");
    expect(progressText(progress({ format: "pdf", elapsed_seconds: 0.4 }))).toBe("Rendering PDF.");
    expect(progressText(progress({ format: "pdf", state: "queued", rendering: null }))).toBe(
      "PDF waits for another report to be rendered (12 s).",
    );
  });
});
