import { describe, expect, it, vi } from "vitest";
import { SseParser, subscribeScanEvents, toScanEvent, type StreamState } from "@/api/events";
import { api } from "@/api/client";
import type { ScanEvent } from "@/api/types";

describe("SseParser", () => {
  it("parses frames split across chunks", () => {
    const p = new SseParser();
    expect(p.push("id: 1\nevent: stage\nda")).toEqual([]);
    const out = p.push('ta: {"name":"parse","status":"started"}\n\n: keep-alive\n\n');
    expect(out).toEqual([{ id: "1", event: "stage", data: '{"name":"parse","status":"started"}' }]);
  });
  it("maps messages to typed events", () => {
    expect(toScanEvent({ event: "done", data: '{"status":"completed"}' })).toEqual({ type: "done", status: "completed" });
    expect(toScanEvent({ event: "progress", data: '{"percent":40,"message":"m"}' })).toEqual({
      type: "progress",
      percent: 40,
      message: "m",
    });
    expect(toScanEvent({ event: "unknown", data: "{}" })).toBeNull();
    expect(toScanEvent({ event: "finding", data: '{"id":"f1","severity":"high","title":"t"}' })).toEqual({
      type: "finding",
      id: "f1",
      severity: "high",
      title: "t",
    });
    expect(toScanEvent({ event: "finding", data: '{"id":"f2","severity":"bogus","title":"t"}' })).toMatchObject({ severity: "info" });
  });
});

function streamOf(text: string): Response {
  // A minimal Response-like object: jsdom's Blob streams cross realms badly.
  const chunks = [text];
  const body = {
    getReader: () => ({
      read: async () => {
        const c = chunks.shift();
        return c === undefined ? { done: true, value: undefined } : { done: false, value: c };
      },
    }),
  };
  return { ok: true, status: 200, body } as unknown as Response;
}

describe("subscribeScanEvents", () => {
  it("delivers events and resumes with Last-Event-ID", async () => {
    const calls: Record<string, string>[] = [];
    let n = 0;
    const fetchImpl = vi.fn(async (_url: string, init: RequestInit) => {
      calls.push(init.headers as Record<string, string>);
      n++;
      if (n === 1) return streamOf('id: 4\nevent: log\ndata: {"level":"info","message":"a"}\n\n');
      return streamOf('id: 5\nevent: done\ndata: {"status":"completed"}\n\n');
    });
    const events: ScanEvent[] = [];
    const states: StreamState[] = [];
    await new Promise<void>((resolve) => {
      subscribeScanEvents("s1", {
        onEvent: (e) => events.push(e),
        onState: (s) => {
          states.push(s);
          if (s === "closed") resolve();
        },
        baseDelayMs: 1,
        fetchImpl: fetchImpl as unknown as typeof fetch,
      });
    });
    expect(events.map((e) => e.type)).toEqual(["log", "done"]);
    expect(calls[1]?.["Last-Event-ID"]).toBe("4");
  });

  it("falls back after three failures", async () => {
    const fetchImpl = vi.fn(async () => new Response("no", { status: 503 }));
    const state = await new Promise<StreamState>((resolve) => {
      subscribeScanEvents("s1", {
        onEvent: () => {},
        onState: (s) => s === "fallback" && resolve(s),
        baseDelayMs: 1,
        fetchImpl: fetchImpl as unknown as typeof fetch,
      });
    });
    expect(state).toBe("fallback");
    expect(fetchImpl).toHaveBeenCalledTimes(3);
  });

  it("reads the event log while the stream is down, without repeating an event, until the scan is over", async () => {
    let n = 0;
    const fetchImpl = vi.fn(async () => {
      n++;
      if (n === 1) return streamOf('id: 1\nevent: log\ndata: {"level":"info","message":"a"}\n\n');
      return new Response("no", { status: 503 });
    });
    const log = [
      { id: 1, type: "log", data: { level: "info", message: "a" } },
      { id: 2, type: "log", data: { level: "info", message: "b" } },
      { id: 3, type: "done", data: { status: "completed" } },
    ];
    let polls = 0;
    api.setMockHandler(async (_m, path) => {
      expect(path).toBe("/scans/s1/log");
      polls++;
      return polls === 1 ? log.slice(0, 2) : log;
    });
    const events: ScanEvent[] = [];
    const states: StreamState[] = [];
    try {
      await new Promise<void>((resolve) => {
        subscribeScanEvents("s1", {
          onEvent: (e) => events.push(e),
          onState: (s) => {
            states.push(s);
            if (s === "closed") resolve();
          },
          baseDelayMs: 1,
          pollMs: 1,
          fetchImpl: fetchImpl as unknown as typeof fetch,
        });
      });
    } finally {
      api.setMockHandler(null);
    }
    expect(events.map((e) => (e.type === "log" ? e.message : e.type))).toEqual(["a", "b", "done"]);
    expect(states).toContain("fallback");
    // The stream is tried again between two readings of the log.
    expect(fetchImpl.mock.calls.length).toBeGreaterThan(3);
  });
});
