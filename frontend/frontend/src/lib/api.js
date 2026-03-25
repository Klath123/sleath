const BASE_URL = import.meta.env.VITE_PROXY_URL || "http://localhost:8000";

export const api = {
  get:  (path)         => fetch(`${BASE_URL}${path}`),
  post: (path, body)   => fetch(`${BASE_URL}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }),
  stream: (path)       => new EventSource(`${BASE_URL}${path}`),
};
