export function apiFetch(path, options = {}) {
  if (window.sidecar?.fetch) return window.sidecar.fetch(path, options);
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  return fetch(path, { ...options, headers });
}

export async function apiPostJson(path, payload = {}, signal = undefined) {
  const res = await apiFetch(path, { method: 'POST', body: JSON.stringify(payload), signal });
  let data = null;
  try {
    data = await res.json();
  } catch {
    throw new Error(`HTTP ${res.status}`);
  }
  if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}

export function createToastController(toastBanner) {
  let timer = null;
  return function showToast(msg, isError = false) {
    toastBanner.textContent = msg;
    toastBanner.classList.toggle('error', isError);
    toastBanner.classList.remove('hidden');
    clearTimeout(timer);
    timer = setTimeout(() => toastBanner.classList.add('hidden'), 3500);
  };
}
