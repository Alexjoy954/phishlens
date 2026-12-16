import React, { useState } from "react";
import { Menu, Shield } from "lucide-react";
import { api } from "./api/client";
import Sidebar from "./components/Sidebar";
import AboutMethodology from "./pages/AboutMethodology";
import Analytics from "./pages/Analytics";
import Dashboard from "./pages/Dashboard";
import ScanHistory from "./pages/ScanHistory";
import Settings from "./pages/Settings";
import ThreatIntelligence from "./pages/ThreatIntelligence";
import UrlScanner from "./pages/UrlScanner";

export default function App() {
  const [activePage, setActivePage] = useState("dashboard");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [activeScan, setActiveScan] = useState(null);

  async function handleOpenScan(scanId) {
    try {
      const fullScan = await api.getScanDetail(scanId);
      setActiveScan(fullScan);
      setActivePage("scanner");
    } catch (err) {
      console.error("Failed to load scan:", err);
    }
  }

  return (
    <div className="flex min-h-screen bg-[#070b14] text-slate-100">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        mobileOpen={mobileOpen}
        onClose={() => setMobileOpen(false)}
      />

      <div className="flex flex-1 flex-col min-w-0">
        {/* Mobile Top Bar */}
        <header className="flex items-center justify-between border-b border-slate-800/80 bg-[#0b1120] px-4 py-3 lg:hidden">
          <div className="flex items-center gap-2.5">
            <Shield className="h-5 w-5 text-cyan-400" />
            <span className="font-semibold text-slate-100">PhishLens</span>
          </div>
          <button
            onClick={() => setMobileOpen(true)}
            className="rounded-md p-1.5 text-slate-300 hover:bg-slate-800"
            aria-label="Open menu"
          >
            <Menu className="h-5 w-5" />
          </button>
        </header>

        <main className="flex-1 p-5 sm:p-8 max-w-7xl w-full mx-auto">
          {activePage === "dashboard" && (
            <Dashboard
              onOpenScan={handleOpenScan}
              onNavigateScanner={() => setActivePage("scanner")}
            />
          )}
          {activePage === "scanner" && (
            <UrlScanner activeScan={activeScan} setActiveScan={setActiveScan} />
          )}
          {activePage === "threat-intel" && <ThreatIntelligence />}
          {activePage === "history" && <ScanHistory onOpenScan={handleOpenScan} />}
          {activePage === "analytics" && <Analytics />}
          {activePage === "about" && <AboutMethodology />}
          {activePage === "settings" && <Settings />}
        </main>
      </div>
    </div>
  );
}
