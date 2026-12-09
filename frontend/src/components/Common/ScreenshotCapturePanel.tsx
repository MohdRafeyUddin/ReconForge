import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Camera, Loader2, AlertCircle, CheckCircle2 } from "lucide-react";
import { apiCall, API_BASE_URL } from "../../services/api";

const origin = API_BASE_URL.replace(/\/api\/v1\/?$/, "");
const TERMINAL = new Set(["completed", "failed", "stopped", "interrupted"]);

export interface ScreenshotItem {
  job_id?: string;
  url?: string;
  host?: string;
  filename?: string;
  image_url?: string;
  first_seen?: string;
}

export function normalizeScreenshotUrl(value?: string): string {
  return String(value || "").trim().replace(/\/+$/, "").toLowerCase();
}

export function screenshotUrlKey(value?: string): string {
  // Ignore scheme + trailing-slash differences, but keep host/path/query so
  // unrelated URLs on the same host never share a screenshot.
  return normalizeScreenshotUrl(value).replace(/^https?:\/\//, "");
}

export function findScreenshotForUrl(
  items: ScreenshotItem[],
  url: string
): ScreenshotItem | null {
  const raw = String(url || "").trim();
  if (!raw) return null;
  const candidates = [raw];
  if (!/^https?:\/\//i.test(raw)) {
    candidates.push(`https://${raw}`, `http://${raw}`);
  }
  const wanted = new Set(candidates.map(screenshotUrlKey).filter(Boolean));
  if (wanted.size === 0) return null;
  // Exact URL match only (scheme-insensitive). If this URL was not captured,
  // no screenshot is shown for the row.
  return (
    (items || []).find(
      (item) => Boolean(item.url) && wanted.has(screenshotUrlKey(item.url))
    ) || null
  );
}

export const InlineScreenshot: React.FC<{
  shot?: ScreenshotItem | null;
  className?: string;
}> = ({ shot, className = "" }) => {
  if (!shot?.image_url) return null;
  return (
    <a
      href={`${origin}${shot.image_url}`}
      target="_blank"
      rel="noopener noreferrer"
      className={`block w-40 shrink-0 ${className}`}
      title={shot.url || shot.host || "Screenshot"}
    >
      <img
        src={`${origin}${shot.image_url}`}
        alt={shot.url || shot.host || "Screenshot"}
        className="w-40 h-24 object-cover rounded border border-dark-border bg-black/30"
        loading="lazy"
      />
    </a>
  );
};

export const SCREENSHOTS_UPDATED_EVENT = "reconforge:screenshots-updated";

export const CapturedScreenshotGallery: React.FC<{
  items: ScreenshotItem[];
  title?: string;
  max?: number;
}> = ({ items, title = "Captured screenshots", max = 60 }) => {
  const visible = (items || []).filter((item) => Boolean(item.image_url)).slice(0, max);
  if (visible.length === 0) return null;
  return (
    <div className="bg-dark-bg/60 border border-dark-border rounded-lg p-3">
      <div className="flex items-center justify-between mb-2">
        <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-200">
          {title} — {visible.length}
        </span>
        <span className="text-[10px] font-mono text-slate-500">
          Screenshot + URL, shown inside this tab
        </span>
      </div>
      <div className="flex flex-wrap gap-2 max-h-64 overflow-y-auto">
        {visible.map((item, idx) => (
          <div
            key={`${item.image_url}-${idx}`}
            className="w-44 bg-dark-card border border-dark-border rounded overflow-hidden"
          >
            <a
              href={`${origin}${item.image_url}`}
              target="_blank"
              rel="noopener noreferrer"
              className="block"
              title={item.url || item.host || "Screenshot"}
            >
              <img
                src={`${origin}${item.image_url}`}
                alt={item.url || item.host || "Screenshot"}
                className="w-full h-24 object-cover bg-black/30"
                loading="lazy"
              />
            </a>
            <div className="p-1.5 text-[9px] font-mono text-cyber-accent break-all leading-tight">
              {item.url || item.host || "captured URL"}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

/**
 * Loads the latest screenshot run for a project and refreshes whenever a
 * capture panel (or the Extracted URL Actions screenshot run) reports new
 * screenshots. This keeps inline thumbnails working independently of any one
 * panel's local state.
 */
export function useProjectScreenshots(projectId?: string) {
  const [items, setItems] = useState<ScreenshotItem[]>([]);

  const refresh = useCallback(async () => {
    if (!projectId) return;
    try {
      const data: any = await apiCall(
        `/assets/project/${projectId}/screenshots`
      );
      setItems(
        (data?.items || []).filter((item: ScreenshotItem) => Boolean(item.image_url))
      );
    } catch {
      // non-fatal
    }
  }, [projectId]);

  useEffect(() => {
    refresh();
    const handler = () => refresh();
    window.addEventListener(SCREENSHOTS_UPDATED_EVENT, handler);
    return () => window.removeEventListener(SCREENSHOTS_UPDATED_EVENT, handler);
  }, [refresh]);

  return { items, refresh };
}

interface ScreenshotCapturePanelProps {
  projectId?: string;
  urls: string[];
  defaultLimit?: number;
  title?: string;
  onCaptured?: (items: ScreenshotItem[]) => void;
}

/**
 * Per-tab screenshot capture: take the first N URLs from the current tab,
 * screenshot them through the targeted GoWitness run, and show the captured
 * images (with URLs) inside this tab. Unreachable URLs produce no screenshot
 * and are omitted.
 */
export const ScreenshotCapturePanel: React.FC<ScreenshotCapturePanelProps> = ({
  projectId,
  urls,
  defaultLimit = 50,
  title = "Screenshots",
  onCaptured,
}) => {
  const [limit, setLimit] = useState(String(defaultLimit));
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [results, setResults] = useState<ScreenshotItem[]>([]);
  const [capturedKeys, setCapturedKeys] = useState<Set<string>>(new Set());
  const cancelled = useRef(false);

  useEffect(() => {
    return () => {
      cancelled.current = true;
    };
  }, []);

  const refreshCapturedKeys = useCallback(async () => {
    if (!projectId) return;
    try {
      const data: any = await apiCall(
        `/assets/project/${projectId}/screenshot-urls`
      );
      const keys = new Set<string>(
        (data?.urls || [])
          .map((value: string) => screenshotUrlKey(value))
          .filter(Boolean)
      );
      setCapturedKeys(keys);
    } catch {
      // non-fatal
    }
  }, [projectId]);

  useEffect(() => {
    refreshCapturedKeys();
    const handler = () => refreshCapturedKeys();
    window.addEventListener(SCREENSHOTS_UPDATED_EVENT, handler);
    return () => window.removeEventListener(SCREENSHOTS_UPDATED_EVENT, handler);
  }, [refreshCapturedKeys]);

  const uniqueUrls = useMemo(() => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const raw of urls || []) {
      let value = String(raw || "").trim();
      if (!value) continue;
      if (!/^https?:\/\//i.test(value)) {
        if (!/^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?(\/|$)/i.test(value)) continue;
        value = `https://${value}`;
      }
      if (!seen.has(value)) {
        seen.add(value);
        out.push(value);
      }
    }
    return out;
  }, [urls]);

  const remainingUrls = useMemo(
    () =>
      uniqueUrls.filter(
        (value) => !capturedKeys.has(screenshotUrlKey(value))
      ),
    [uniqueUrls, capturedKeys]
  );

  const capture = async () => {
    if (!projectId || busy) return;
    const parsed = parseInt(limit, 10);
    const count = Math.max(1, Math.min(Number.isFinite(parsed) && parsed > 0 ? parsed : defaultLimit, 1000));
    const targets = remainingUrls.slice(0, count);
    if (targets.length === 0) {
      setError(
        uniqueUrls.length > 0
          ? "All URLs in this tab already have screenshots."
          : "No screenshot-eligible URLs are available in this tab."
      );
      return;
    }
    setBusy(true);
    setError("");
    setResults([]);
    setStatus(`Screenshotting the first ${targets.length} URL(s)...`);
    try {
      const timeCap = Math.max(300, Math.min(3600, targets.length * 15));
      const created: any = await apiCall(`/jobs/project/${projectId}/targeted`, {
        method: "POST",
        body: JSON.stringify({
          tool: "screenshots",
          hosts: targets,
          time_cap_seconds: timeCap,
        }),
      });
      let job: any = created;
      for (let i = 0; i < 800; i++) {
        if (cancelled.current) return;
        if (job?.status && TERMINAL.has(String(job.status))) break;
        await new Promise((resolve) => setTimeout(resolve, 1500));
        job = await apiCall(`/jobs/${created.id}`);
      }
      // Screenshot assets can become visible a moment after the job reports
      // completed. Retry the lookup a few times before giving up.
      const fetchCaptured = async (): Promise<ScreenshotItem[]> => {
        let items: ScreenshotItem[] = [];
        try {
          const jobShots: any = await apiCall(
            `/assets/project/${projectId}/screenshots?job_id=${encodeURIComponent(created.id)}`
          );
          items = (jobShots.items || []).filter(
            (item: ScreenshotItem) => Boolean(item.image_url)
          );
        } catch {
          items = [];
        }
        if (items.length > 0) return items;
        try {
          const allShots: any = await apiCall(
            `/assets/project/${projectId}/screenshots`
          );
          const allItems = (allShots.items || []).filter(
            (item: ScreenshotItem) => Boolean(item.image_url)
          );
          const byJob = allItems.filter(
            (item: ScreenshotItem) =>
              String(item.job_id || "") === String(created.id)
          );
          if (byJob.length > 0) return byJob;
          const wantedUrls = new Set(targets.map((u) => normalizeScreenshotUrl(u)));
          const wantedHosts = new Set(
            targets
              .map((u) => {
                try {
                  return new URL(u).hostname.toLowerCase();
                } catch {
                  return "";
                }
              })
              .filter(Boolean)
          );
          return allItems.filter((item: ScreenshotItem) => {
            const urlMatch = wantedUrls.has(normalizeScreenshotUrl(item.url));
            const hostMatch =
              Boolean(item.host) &&
              wantedHosts.has(String(item.host).toLowerCase());
            return urlMatch || hostMatch;
          });
        } catch {
          return items;
        }
      };

      let items = await fetchCaptured();
      for (let attempt = 0; items.length === 0 && attempt < 6; attempt++) {
        if (cancelled.current) return;
        await new Promise((resolve) => setTimeout(resolve, 1200));
        items = await fetchCaptured();
      }

      setResults(items);
      onCaptured?.(items);
      setCapturedKeys((prev) => {
        const next = new Set(prev);
        for (const item of items) {
          if (item.url) next.add(screenshotUrlKey(item.url));
        }
        return next;
      });
      try {
        window.dispatchEvent(new Event(SCREENSHOTS_UPDATED_EVENT));
      } catch {
        // ignore
      }
      await refreshCapturedKeys();
      if (items.length > 0) {
        setStatus(
          `Captured ${items.length} screenshot(s) from the first ${targets.length} URL(s). They are shown inline in this tab and also in the global Screenshots tab.`
        );
      } else if (String(job?.status || "") === "failed") {
        setError(`Screenshot run failed; no images were captured for the first ${targets.length} URL(s).`);
        setStatus("");
      } else {
        setError(
          `No reachable URLs were captured from the first ${targets.length} URL(s) (first tried: ${targets[0]}). Dead/404 URLs are skipped — try a higher number or live rows.`
        );
        setStatus("");
      }
    } catch (err: any) {
      setError(err?.message || "Screenshot capture failed");
      setStatus("");
    } finally {
      setBusy(false);
      try {
        // Refresh inline maps even if polling/fetching hit a transient error.
        window.dispatchEvent(new Event(SCREENSHOTS_UPDATED_EVENT));
      } catch {
        // ignore
      }
    }
  };

  return (
    <div className="bg-dark-bg/60 border border-dark-border rounded-lg p-3 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Camera className="w-4 h-4 text-cyber-accent" />
          <span className="text-[11px] font-mono font-bold uppercase tracking-wider text-slate-200">
            {title}
          </span>
          <span className="px-1.5 py-0.5 rounded border border-cyber-accent/40 bg-cyber-accent/10 text-cyber-accent text-[8px] font-bold uppercase">
            shows inline
          </span>
          <span className="text-[10px] font-mono text-slate-500">
            {remainingUrls.length} remaining / {uniqueUrls.length} total URL(s)
            {uniqueUrls.length > 0 && remainingUrls.length === 0 && (
              <span className="ml-1 text-cyber-success">— all captured</span>
            )}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-[10px] font-mono text-slate-400 uppercase">
            First
          </label>
          <input
            type="number"
            min={1}
            max={1000}
            value={limit}
            onChange={(e) => setLimit(e.target.value)}
            className="w-20 bg-dark-input border border-dark-border rounded px-2 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyber-accent"
            title="Number of URLs to screenshot"
          />
          <span className="text-[10px] font-mono text-slate-400 uppercase">links</span>
          <button
            onClick={capture}
            disabled={busy || !projectId || remainingUrls.length === 0}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-cyber-accent/50 bg-cyber-accent/15 text-cyber-accent text-xs font-bold hover:bg-cyber-accent/25 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
          >
            {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Camera className="w-3.5 h-3.5" />}
            <span>{busy ? "Capturing..." : "Screenshot"}</span>
          </button>
        </div>
      </div>

      {status && !error && (
        <div className="flex items-center gap-2 text-[10px] font-mono text-slate-400">
          {busy ? (
            <Loader2 className="w-3 h-3 animate-spin text-cyber-accent" />
          ) : (
            <CheckCircle2 className="w-3 h-3 text-cyber-success" />
          )}
          <span>{status}</span>
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 text-[10px] font-mono text-rose-300">
          <AlertCircle className="w-3 h-3" /> {error}
        </div>
      )}

      {results.length > 0 && (
        <div className="flex flex-wrap gap-2 max-h-72 overflow-y-auto pt-1">
          {results.map((item, idx) => (
            <a
              key={`${item.image_url}-${idx}`}
              href={`${origin}${item.image_url}`}
              target="_blank"
              rel="noopener noreferrer"
              className="w-44 shrink-0 bg-dark-card border border-dark-border rounded overflow-hidden hover:border-cyber-accent/50 transition-colors"
              title={item.url || item.host || "Screenshot"}
            >
              <img
                src={`${origin}${item.image_url}`}
                alt={item.url || item.host || "Screenshot"}
                className="w-full h-24 object-cover bg-black/30"
                loading="lazy"
              />
              <div className="p-1.5 text-[9px] font-mono text-cyber-accent break-all leading-tight">
                {item.url || item.host || "captured URL"}
              </div>
            </a>
          ))}
        </div>
      )}
    </div>
  );
};
