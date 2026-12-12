const API_BASE = "https://api.cloudflare.com/client/v4";

export class CfApiError extends Error {
  constructor(
    public status: number,
    public body: string,
  ) {
    super(`Cloudflare API ${status}: ${body.slice(0, 1000)}`);
  }
}

interface Envelope<T> {
  success: boolean;
  errors?: Array<{ code: number; message: string }>;
  result: T;
  result_info?: { page: number; total_pages: number } | null;
}

function headers(env: Env): Record<string, string> {
  return {
    authorization: `Bearer ${env.CF_API_TOKEN}`,
    "content-type": "application/json",
  };
}

async function request<T>(env: Env, path: string, init: RequestInit = {}): Promise<Envelope<T>> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: { ...headers(env), ...init.headers },
  });
  const text = await res.text();
  let json: Envelope<T>;
  try {
    json = JSON.parse(text) as Envelope<T>;
  } catch {
    throw new CfApiError(res.status, text);
  }
  if (!res.ok || !json.success) throw new CfApiError(res.status, text);
  return json;
}

// Standard-envelope GET/POST/DELETE; returns `result` only.
export async function cfApi<T>(env: Env, path: string, init: RequestInit = {}): Promise<T> {
  return (await request<T>(env, path, init)).result;
}

// Same, but also returns pagination info (for /zones etc.).
export async function cfApiList<T>(
  env: Env,
  path: string,
): Promise<{ result: T; resultInfo: { page: number; total_pages: number } | null }> {
  const env1 = await request<T>(env, path);
  return { result: env1.result, resultInfo: env1.result_info ?? null };
}

// GraphQL Analytics API. Throws CfApiError on HTTP or GraphQL errors.
export async function cfGraphql<T>(
  env: Env,
  query: string,
  variables: Record<string, unknown>,
): Promise<T> {
  const res = await fetch(`${API_BASE}/graphql`, {
    method: "POST",
    headers: headers(env),
    body: JSON.stringify({ query, variables }),
  });
  const text = await res.text();
  let json: { data?: T; errors?: Array<{ message: string }> };
  try {
    json = JSON.parse(text) as { data?: T; errors?: Array<{ message: string }> };
  } catch {
    throw new CfApiError(res.status, text);
  }
  if (!res.ok || (json.errors && json.errors.length > 0)) {
    throw new CfApiError(res.status, JSON.stringify(json.errors ?? text));
  }
  return json.data as T;
}
