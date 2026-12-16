import React from "react";
import { Radar } from "lucide-react";

export default function LoadingScanner() {
  return (
    <div className="rounded-xl border border-cyan-500/25 bg-[#0b1120] p-8 text-center">
      <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-full bg-cyan-500/10 border border-cyan-500/30">
        <Radar className="h-7 w-7 text-cyan-400 animate-spin" />
      </div>
      <h3 className="mt-4 text-base font-semibold text-slate-100">
        Analyzing URL Security Posture
      </h3>
      <p className="mt-1 text-sm text-slate-400">
        Running lexical inspection, SSRF-safe DNS &amp; RDAP lookups, TLS metadata check, and risk scoring...
      </p>
      <div className="mx-auto mt-5 h-1.5 w-64 overflow-hidden rounded-full bg-slate-800">
        <div className="h-full w-1/2 animate-pulse rounded-full bg-cyan-500" />
      </div>
    </div>
  );
}
