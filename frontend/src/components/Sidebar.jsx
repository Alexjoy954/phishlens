import React from "react";
import {
  Activity,
  BarChart3,
  BookOpen,
  History,
  LayoutDashboard,
  Radar,
  Settings,
  Shield,
  X,
} from "lucide-react";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "scanner", label: "URL Scanner", icon: Radar },
  { id: "threat-intel", label: "Threat Intelligence", icon: Activity },
  { id: "history", label: "Scan History", icon: History },
  { id: "analytics", label: "Analytics", icon: BarChart3 },
  { id: "about", label: "About & Methodology", icon: BookOpen },
  { id: "settings", label: "Settings", icon: Settings },
];

export default function Sidebar({ activePage, onNavigate, mobileOpen, onClose }) {
  const navContent = (
    <div className="flex h-full flex-col bg-[#0b1120] border-r border-slate-800/80 w-64">
      <div className="flex items-center justify-between px-5 py-5 border-b border-slate-800/80">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-base font-semibold tracking-tight text-slate-100">
              PhishLens
            </div>
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Threat Analysis
            </div>
          </div>
        </div>
        <button
          onClick={onClose}
          className="lg:hidden rounded-md p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 space-y-1 px-3 py-4">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              onClick={() => {
                onNavigate(item.id);
                onClose();
              }}
              className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                active
                  ? "bg-cyan-500/10 text-cyan-300 border border-cyan-500/25"
                  : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200 border border-transparent"
              }`}
            >
              <Icon className={`h-4 w-4 ${active ? "text-cyan-400" : "text-slate-400"}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="border-t border-slate-800/80 p-4 text-xs text-slate-500">
        <div className="font-medium text-slate-400">Passive Inspection Mode</div>
        <div className="mt-1 leading-relaxed">
          Submitted URLs are never visited, rendered, or executed.
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <aside className="hidden lg:block lg:flex-shrink-0">{navContent}</aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={onClose}
          />
          <div className="relative z-10">{navContent}</div>
        </div>
      )}
    </>
  );
}
