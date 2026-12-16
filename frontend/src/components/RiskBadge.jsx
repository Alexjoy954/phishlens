import React from "react";

export function getRiskStyle(classification) {
  switch (classification) {
    case "Low Risk":
      return {
        badge: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
        stroke: "#10b981",
        text: "text-emerald-400",
        bar: "bg-emerald-500",
      };
    case "Moderate Risk":
      return {
        badge: "bg-yellow-500/10 text-yellow-400 border-yellow-500/30",
        stroke: "#eab308",
        text: "text-yellow-400",
        bar: "bg-yellow-500",
      };
    case "High Risk":
      return {
        badge: "bg-orange-500/10 text-orange-400 border-orange-500/30",
        stroke: "#f97316",
        text: "text-orange-400",
        bar: "bg-orange-500",
      };
    case "Critical Risk":
      return {
        badge: "bg-red-500/10 text-red-400 border-red-500/30",
        stroke: "#ef4444",
        text: "text-red-400",
        bar: "bg-red-500",
      };
    default:
      return {
        badge: "bg-slate-500/10 text-slate-300 border-slate-500/30",
        stroke: "#38bdf8",
        text: "text-cyan-400",
        bar: "bg-cyan-500",
      };
  }
}

export default function RiskBadge({ classification }) {
  const style = getRiskStyle(classification);
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${style.badge}`}
    >
      {classification}
    </span>
  );
}
