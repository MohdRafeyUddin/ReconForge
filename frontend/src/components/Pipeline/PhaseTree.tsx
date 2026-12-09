import React from "react";
import { CheckCircle2, Circle, RotateCcw, SkipForward } from "lucide-react";
import type { PhaseTreeItem } from "../../constants/pipelinePhases";
import { phaseLabel } from "../../constants/pipelinePhases";

interface PhaseTreeProps {
  phases: PhaseTreeItem[];
  title?: string;
  compact?: boolean;
  resumePhase?: string | null;
}

const STATE_META: Record<
  PhaseTreeItem["state"],
  { icon: React.ComponentType<{ className?: string }>; color: string; label: string }
> = {
  completed: { icon: CheckCircle2, color: "text-cyber-success", label: "Completed" },
  skipped: { icon: SkipForward, color: "text-slate-500", label: "Skipped" },
  current: { icon: RotateCcw, color: "text-amber-400", label: "Resume point" },
  pending: { icon: Circle, color: "text-slate-600", label: "Pending" },
};

export const PhaseTree: React.FC<PhaseTreeProps> = ({
  phases,
  title = "Pipeline Phases",
  compact = false,
  resumePhase,
}) => {
  const resumeId = resumePhase || phases.find((phase) => phase.state === "current")?.id;

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
        <span className="text-[11px] font-bold text-slate-300 uppercase tracking-wider">
          {title}
        </span>
        {resumeId && (
          <span className="text-[10px] text-amber-300 font-mono">
            Resume from: {phaseLabel(resumeId)}
          </span>
        )}
      </div>
      <div className={compact ? "grid grid-cols-1 sm:grid-cols-2 gap-1.5" : "space-y-1.5"}>
        {phases.map((phase) => {
          const meta = STATE_META[phase.state];
          const Icon = meta.icon;
          const isCurrent = phase.state === "current";
          return (
            <div
              key={phase.id}
              className={`flex items-center gap-2 rounded border px-2.5 py-1.5 ${
                isCurrent
                  ? "bg-amber-500/10 border-amber-500/40"
                  : phase.state === "completed"
                    ? "bg-cyber-success/5 border-cyber-success/20"
                    : "bg-dark-bg border-dark-border"
              }`}
            >
              <Icon className={`w-3.5 h-3.5 shrink-0 ${meta.color}`} />
              <span
                className={`flex-1 truncate text-[11px] ${
                  isCurrent
                    ? "text-amber-200 font-bold"
                    : phase.state === "completed"
                      ? "text-slate-200"
                      : phase.state === "skipped"
                        ? "text-slate-500"
                        : "text-slate-400"
                }`}
              >
                {phase.label}
              </span>
              <span
                className={`text-[9px] uppercase tracking-wider font-mono shrink-0 ${
                  isCurrent ? "text-amber-300 font-bold" : "text-slate-500"
                }`}
              >
                {isCurrent ? "RESUME POINT" : meta.label}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};
