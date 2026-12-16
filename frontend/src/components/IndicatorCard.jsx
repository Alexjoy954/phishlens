import React from "react";
import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";

const SEVERITY_STYLES = {
  critical: "bg-red-500/10 text-red-400 border-red-500/30",
  high: "bg-orange-500/10 text-orange-400 border-orange-500/30",
  moderate: "bg-yellow-500/10 text-yellow-400 border-yellow-500/30",
  low: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
};

export default function IndicatorCard({ indicator }) {
  const isConfirmedTI = indicator.signal_type === "confirmed_threat_intel";
  const sevStyle = SEVERITY_STYLES[indicator.severity] || SEVERITY_STYLES.low;

  return (
    <div className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-4 transition-colors hover:border-slate-700">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-center gap-2.5">
          {isConfirmedTI ? (
            <ShieldAlert className="h-4 w-4 text-red-400 flex-shrink-0" />
          ) : (
            <AlertTriangle className="h-4 w-4 text-cyan-400 flex-shrink-0" />
          )}
          <h4 className="text-sm font-semibold text-slate-100">{indicator.name}</h4>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`rounded-full border px-2 py-0.5 text-[11px] font-medium uppercase ${sevStyle}`}
          >
            {indicator.severity}
          </span>
          <span className="rounded-md bg-slate-800 px-2 py-0.5 text-xs font-mono text-cyan-300">
            +{indicator.contribution} pts
          </span>
        </div>
      </div>

      <p className="mt-2 text-xs text-slate-400">{indicator.description}</p>

      <div className="mt-3 rounded-lg bg-[#070b14] border border-slate-800/80 px-3 py-2 text-xs">
        <span className="font-medium text-slate-300">Observed Evidence: </span>
        <span className="text-slate-400 break-all">{indicator.observed_evidence}</span>
      </div>

      <div className="mt-2.5 flex items-start gap-2 text-xs text-slate-300">
        <CheckCircle2 className="h-3.5 w-3.5 text-cyan-400 mt-0.5 flex-shrink-0" />
        <span>{indicator.recommended_action}</span>
      </div>
    </div>
  );
}
