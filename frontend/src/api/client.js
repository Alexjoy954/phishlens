const API_BASE = import.meta.env.VITE_API_BASE_URL || "/api";

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody.detail) message = errBody.detail;
    } catch {
      // ignore non-JSON error body
    }
    throw new Error(message);
  }

  return res.json();
}

export const api = {
  health: () => request("/health"),
  scanUrl: (url, consentExternalTi = false) =>
    request("/scan", {
      method: "POST",
      body: JSON.stringify({ url, consent_external_ti: consentExternalTi }),
    }),
  getDashboard: () => request("/analytics/dashboard"),
  getHistory: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "" && v !== "All") {
        qs.set(k, String(v));
      }
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request(`/history${suffix}`);
  },
  getScanDetail: (scanId) => request(`/history/${encodeURIComponent(scanId)}`),
  deleteScan: (scanId) =>
    request(`/history/${encodeURIComponent(scanId)}`, { method: "DELETE" }),
  clearHistory: () => request("/history?confirm=true", { method: "DELETE" }),
  getPdfUrl: (scanId) => `${API_BASE}/scans/${encodeURIComponent(scanId)}/pdf`,
  getExportUrl: (format, params = {}) => {
    const qs = new URLSearchParams({ format });
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "" && v !== "All") {
        qs.set(k, String(v));
      }
    });
    return `${API_BASE}/history/export?${qs.toString()}`;
  },
  getThreatIntelStatus: () => request("/threat-intel/status"),
  getMlMetrics: () => request("/ml/metrics"),
  getWeights: () => request("/settings/weights"),
  updateWeights: (weights) =>
    request("/settings/weights", {
      method: "PUT",
      body: JSON.stringify({ weights }),
    }),
};
