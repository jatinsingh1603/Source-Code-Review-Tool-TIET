import { useEffect, useRef, useState } from "react";
import { loadScanLog, subscribeScanEvents, type StreamState } from "@/api/events";
import type { ScanEvent } from "@/api/types";

export type Ev = ScanEvent & { t: number };

function timed(e: ScanEvent): Ev {
  const t = e.at ? Date.parse(e.at) : Date.now();
  return { ...e, t: Number.isNaN(t) ? Date.now() : t };
}

export const CATCH_UP_MS = 3000;

/**
 * Collect a scan's events: the server replays history, then streams until `done`.
 * For a scan that has already ended (`settled`), the replay is held back until it
 * is complete, so the pipeline and the log do not show every stage as skipped
 * and then count up through the history; `ready` says when it is in.
 *
 * A stream can also stay open and deliver nothing (a proxy that buffers it), or the server can
 * stop before it writes `done`. When the scan is over and its end has not arrived after
 * `CATCH_UP_MS`, the whole event log is read once instead.
 */
export function useScanTimeline(scanId: string | undefined, enabled: boolean, settled: boolean) {
  const [events, setEvents] = useState<Ev[]>([]);
  const [stream, setStream] = useState<StreamState>("connecting");
  const [replayed, setReplayed] = useState(false);
  const settledRef = useRef(settled);
  settledRef.current = settled;
  const over = events.some((e) => e.type === "done");
  const stopRef = useRef<() => void>(() => {});
  useEffect(() => {
    setEvents([]);
    setReplayed(false);
    if (!scanId || !enabled) return;
    const buf: Ev[] = [];
    let raf: number | null = null;
    const flush = () => {
      if (raf !== null) clearTimeout(raf);
      raf = null;
      setEvents([...buf]);
    };
    const stop = subscribeScanEvents(scanId, {
      onEvent: (e) => {
        buf.push(timed(e));
        if (e.type === "done") {
          flush();
          setReplayed(true);
        } else if (!settledRef.current && raf === null) raf = window.setTimeout(flush, 80) as unknown as number;
      },
      onState: (s) => {
        setStream(s);
        // The stream ended without a `done` (or gave up): show what arrived.
        if (s === "closed" || s === "fallback") {
          flush();
          setReplayed(true);
        }
      },
    });
    const end = () => {
      stop();
      if (raf !== null) clearTimeout(raf);
      raf = null;
    };
    stopRef.current = end;
    return end;
  }, [scanId, enabled]);
  useEffect(() => {
    if (!scanId || !enabled || !settled || over) return;
    const abort = new AbortController();
    const timer = window.setTimeout(() => {
      loadScanLog(scanId, abort.signal)
        .then((rows) => {
          if (abort.signal.aborted) return;
          stopRef.current();
          setEvents(rows.map((r) => timed(r.event)));
          setStream("closed");
        })
        .catch(() => {
          /* the scan's own state is known; only its log is missing */
        })
        .finally(() => !abort.signal.aborted && setReplayed(true));
    }, CATCH_UP_MS);
    return () => {
      abort.abort();
      window.clearTimeout(timer);
    };
  }, [scanId, enabled, settled, over]);
  return { events, stream, ready: !settled || replayed };
}
