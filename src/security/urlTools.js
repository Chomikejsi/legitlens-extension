export function parseUrl(value) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

export function hostnameOf(value) {
  return parseUrl(value)?.hostname.toLowerCase() || "";
}

export function normalizeHost(hostname = "") {
  return String(hostname).toLowerCase().replace(/^www\./, "");
}

export function isExactOrSubdomain(hostname, officialDomain) {
  const host = normalizeHost(hostname);
  const official = normalizeHost(officialDomain);
  return host === official || host.endsWith(`.${official}`);
}

export function isOfficialHost(hostname, domains) {
  return domains.some((domain) => isExactOrSubdomain(hostname, domain));
}

export function compactHost(hostname = "") {
  return normalizeHost(hostname).replace(/[^a-z0-9]/g, "");
}

export function hasIpHost(hostname = "") {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || /^\[[0-9a-f:]+\]$/i.test(hostname);
}

export function rootDomain(hostname = "") {
  const labels = normalizeHost(hostname).split(".");
  if (labels.length <= 2) return labels.join(".");
  const secondLevel = labels.slice(-3).join(".");
  if (/\.(com|co|org|gov)\.[a-z]{2}$/i.test(secondLevel)) return secondLevel;
  return labels.slice(-2).join(".");
}

export function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i += 1) dp[i][0] = i;
  for (let j = 0; j <= b.length; j += 1) dp[0][j] = j;
  for (let i = 1; i <= a.length; i += 1) {
    for (let j = 1; j <= b.length; j += 1) {
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
      );
    }
  }
  return dp[a.length][b.length];
}

export function deobfuscateBrandText(value = "") {
  return compactHost(value)
    .replaceAll("0", "o")
    .replaceAll("1", "l")
    .replaceAll("3", "e")
    .replaceAll("4", "a")
    .replaceAll("5", "s")
    .replaceAll("7", "t");
}

