import { useCallback, useEffect, useState } from "react";

export type RowMark = "good" | "bad" | null;

const STORAGE_PREFIX = "reconforge:rowmarks:";

function storageKeyFor(projectId?: string): string {
  return `${STORAGE_PREFIX}${projectId || "global"}`;
}

function readMarks(projectId?: string): Record<string, RowMark> {
  try {
    const raw = localStorage.getItem(storageKeyFor(projectId));
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Per-project row triage marks (✓ good / ✗ bad), persisted in localStorage.
 * Marks are scoped per table so the same URL in two tables is independent.
 * Clicking the active mark again clears it back to the default row colour.
 */
export function useRowMarks(projectId?: string) {
  const [marks, setMarks] = useState<Record<string, RowMark>>(() => readMarks(projectId));

  useEffect(() => {
    setMarks(readMarks(projectId));
  }, [projectId]);

  const getMark = useCallback(
    (scope: string, id: string | number | null | undefined): RowMark => {
      if (id === null || id === undefined) return null;
      return marks[`${scope}:${String(id)}`] ?? null;
    },
    [marks]
  );

  const setMark = useCallback(
    (scope: string, id: string | number | null | undefined, mark: "good" | "bad") => {
      if (id === null || id === undefined) return;
      setMarks((prev) => {
        const key = `${scope}:${String(id)}`;
        const next = { ...prev };
        if (prev[key] === mark) {
          delete next[key];
        } else {
          next[key] = mark;
        }
        try {
          localStorage.setItem(storageKeyFor(projectId), JSON.stringify(next));
        } catch {
          // localStorage can be unavailable (private mode/quota); marks still
          // work for the current session.
        }
        return next;
      });
    },
    [projectId]
  );

  return { getMark, setMark };
}

export function rowMarkClass(mark: RowMark): string {
  // `!` keeps the explicit user mark above status-based row tints
  // (e.g. vulnerable takeovers or diff rows).
  if (mark === "good") {
    return "!bg-cyber-success/15 hover:!bg-cyber-success/20 border-l-2 border-l-cyber-success/70";
  }
  if (mark === "bad") {
    return "!bg-cyber-danger/15 hover:!bg-cyber-danger/20 border-l-2 border-l-cyber-danger/70";
  }
  return "";
}
