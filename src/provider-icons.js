const PROVIDERS = [
  { aliases: ["google", "gmail", "youtube"], mark: "G", color: "#4285f4" },
  { aliases: ["microsoft", "office", "outlook", "azure", "live.com"], mark: "M", color: "#6264a7" },
  { aliases: ["github"], mark: "GH", color: "#24292f" },
  { aliases: ["apple", "icloud"], mark: "A", color: "#222222" },
  { aliases: ["facebook", "meta"], mark: "f", color: "#0866ff" },
  { aliases: ["amazon", "aws"], mark: "a", color: "#ff9900" },
  { aliases: ["dropbox"], mark: "D", color: "#0061ff" },
  { aliases: ["discord"], mark: "D", color: "#5865f2" },
  { aliases: ["steam", "valve"], mark: "S", color: "#171a21" },
  { aliases: ["paypal"], mark: "P", color: "#003087" },
  { aliases: ["proton"], mark: "P", color: "#6d4aff" },
  { aliases: ["cloudflare"], mark: "CF", color: "#f38020" },
  { aliases: ["gitlab"], mark: "GL", color: "#fc6d26" },
  { aliases: ["reddit"], mark: "r", color: "#ff4500" },
  { aliases: ["twitter", "x.com"], mark: "X", color: "#111111" },
  { aliases: ["linkedin"], mark: "in", color: "#0a66c2" },
  { aliases: ["twitch"], mark: "T", color: "#9146ff" },
  { aliases: ["spotify"], mark: "S", color: "#168a3d" },
  { aliases: ["slack"], mark: "#", color: "#4a154b" },
  { aliases: ["zoom"], mark: "Z", color: "#2d8cff" },
  { aliases: ["okta"], mark: "O", color: "#007dc1" },
  { aliases: ["atlassian", "jira", "confluence"], mark: "A", color: "#0052cc" },
  { aliases: ["bitwarden"], mark: "BW", color: "#175ddc" },
  { aliases: ["1password"], mark: "1P", color: "#0572ec" },
  { aliases: ["auth0"], mark: "A0", color: "#eb5424" },
  { aliases: ["coinbase"], mark: "C", color: "#0052ff" },
  { aliases: ["binance"], mark: "B", color: "#b88a00" },
  { aliases: ["kraken"], mark: "K", color: "#5741d9" },
  { aliases: ["playstation", "sony"], mark: "PS", color: "#003791" },
  { aliases: ["nintendo"], mark: "N", color: "#e60012" },
  { aliases: ["roblox"], mark: "R", color: "#222222" },
  { aliases: ["ubisoft"], mark: "U", color: "#222222" },
];

export function providerIconFor(issuer = "", label = "") {
  const source = `${issuer} ${label}`.trim().toLocaleLowerCase("en");
  const known = PROVIDERS.find((provider) => provider.aliases.some((alias) => source.includes(alias)));
  if (known) return { mark: known.mark, color: known.color, known: true };
  const first = String(issuer || label || "?").trim().slice(0, 2).toLocaleUpperCase("cs") || "?";
  return { mark: first, color: "#66758a", known: false };
}
