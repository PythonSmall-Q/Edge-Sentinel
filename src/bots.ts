const SEARCH_ENGINE_BOTS: readonly string[] = [
  "googlebot",
  "bingbot",
  "baiduspider",
  "yandexbot",
  "duckduckbot",
  "slurp",
  "applebot",
  "facebookexternalhit",
  "petalbot",
  "sogou",
  "exabot",
  "gptbot",
  "claudebot",
];

export function isSearchEngineBot(userAgent: string | null | undefined): boolean {
  if (userAgent === null || userAgent === undefined || userAgent === "") return false;
  const ua = userAgent.toLowerCase();
  return SEARCH_ENGINE_BOTS.some((bot) => ua.includes(bot));
}
