const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function api(path, options = {}) {
  const token = sessionStorage.getItem("sentinel_token");
  const headers = new Headers(options.headers || {});
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (options.body && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(`${API_URL}${path}`, { ...options, headers });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      message = body.detail || message;
    } catch {
      // Retain the HTTP status message when the response is not JSON.
    }
    if (response.status === 401) {
      sessionStorage.removeItem("sentinel_token");
      sessionStorage.removeItem("sentinel_role");
      window.dispatchEvent(new Event("sentinel-unauthorized"));
    }
    throw new Error(message);
  }
  if (response.status === 204) return null;
  return response;
}

export async function getJson(path) {
  const response = await api(path);
  return response.json();
}

export async function downloadReport() {
  const response = await api("/api/dashboard/report.csv");
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "api-sentinel-report.csv";
  link.click();
  URL.revokeObjectURL(url);
}
