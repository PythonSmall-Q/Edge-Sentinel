// Secrets injected via `wrangler secret put` are invisible to `wrangler types`;
// declare them here so the generated Env (worker-configuration.d.ts) stays untouched.
interface Env {
  CF_API_TOKEN: string;
}
