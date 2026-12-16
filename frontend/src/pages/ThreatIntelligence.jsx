import React, { useEffect, useState } from "react";
import { CheckCircle2, KeyRound, XCircle } from "lucide-react";
import { api } from "../api/client";

export default function ThreatIntelligence() {
  const [providers, setProviders] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .getThreatIntelStatus()
      .then((res) => setProviders(res.providers || []))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">
          Threat Intelligence Integrations
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Optional external reputation providers. API keys are configured strictly via backend environment variables and are never exposed to the browser.
        </p>
      </div>

      {loading ? (
        <div className="text-sm text-slate-400">Checking provider status...</div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {providers.map((p) => (
            <div
              key={p.name}
              className="rounded-xl border border-slate-800/80 bg-[#0b1120] p-5 space-y-3"
            >
              <div className="flex items-center justify-between">
                <h3 className="text-base font-semibold text-slate-100">{p.name}</h3>
                {p.configured ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-0.5 text-xs font-medium text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Configured
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-slate-800 border border-slate-700 px-2.5 py-0.5 text-xs font-medium text-slate-400">
                    <XCircle className="h-3.5 w-3.5" />
                    Not Configured
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400">{p.description}</p>
              <div className="flex items-center gap-2 rounded-lg bg-[#070b14] border border-slate-800 px-3 py-2 text-xs text-slate-300">
                <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
                <span>Backend Env Var:</span>
                <code className="text-cyan-300">{p.env_var}</code>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
