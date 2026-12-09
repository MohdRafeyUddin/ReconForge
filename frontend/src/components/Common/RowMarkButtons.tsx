import React from "react";
import { Check, X } from "lucide-react";
import type { RowMark } from "../../hooks/useRowMarks";

interface RowMarkButtonsProps {
  mark: RowMark;
  onChange: (mark: "good" | "bad") => void;
  className?: string;
}

/**
 * Per-row ✓/✗ triage buttons. Clicking the active mark clears it.
 * The container stops click propagation so row links/expanders don't fire.
 */
export const RowMarkButtons: React.FC<RowMarkButtonsProps> = ({
  mark,
  onChange,
  className = "",
}) => {
  const base =
    "inline-flex items-center justify-center w-6 h-6 rounded border transition-colors cursor-pointer";
  return (
    <div
      className={`inline-flex items-center gap-1 ${className}`}
      onClick={(event) => event.stopPropagation()}
    >
      <button
        type="button"
        onClick={(event) => {
          event.stopPropagation();
          onChange("good");
        }}
        className={`${base} ${
          mark === "good"
            ? "bg-cyber-success/30 border-cyber-success/70 text-cyber-success"
            : "bg-dark-bg border-dark-border text-slate-500 hover:text-cyber-success hover:border-cyber-success/50"
        }`}
        title={mark === "good" ? "Clear good mark" : "Mark as good"}
        aria-label="Mark row as good"
      >
        <Check className="w-3.5 h-3.5" />
      </button>
      <button
        type="button"
        onClick={(event) => {
          event.stopPropagation();
          onChange("bad");
        }}
        className={`${base} ${
          mark === "bad"
            ? "bg-cyber-danger/30 border-cyber-danger/70 text-cyber-danger"
            : "bg-dark-bg border-dark-border text-slate-500 hover:text-cyber-danger hover:border-cyber-danger/50"
        }`}
        title={mark === "bad" ? "Clear bad mark" : "Mark as bad"}
        aria-label="Mark row as bad"
      >
        <X className="w-3.5 h-3.5" />
      </button>
    </div>
  );
};
