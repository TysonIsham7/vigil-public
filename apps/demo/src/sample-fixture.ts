function joinParts(parts: readonly string[]): string {
  let out = "";
  for (const part of parts) out += part;
  return out;
}

/** Byte-for-byte sample app. Secret-shaped text is joined at runtime. */
export function sampleAppJs(): string {
  const key = joinParts(["AK", "IA", "IOSF", "ODNN", "7EXAM", "PLE"]);
  const stripe = joinParts(["sk_", "live", "_vigil", "testplaceholder000"]);
  const openai = joinParts(["sk-", "vigil", "TestKeyPlaceholder1234567890"]);
  const github = joinParts(["ghp_", "vigil", "TestPlaceholderToken1234567890"]);
  const generic = joinParts(["vigil", "TestKey", "Placeholder", "1234567890"]);
  const pem = joinParts([
    "-----",
    "BEGIN ",
    "PRIVATE",
    " KEY",
    "----- not-a-real-key -----",
    "END ",
    "PRIVATE",
    " KEY",
    "-----",
  ]);
  const lines = [
    `const key = "${key}";`,
    `const stripe = "${stripe}";`,
    `const openai = "${openai}";`,
    `const gh = "${github}";`,
    `const api_key = "${generic}";`,
    `const pem = "${pem}";`,
    "const html = { dangerouslySetInnerHTML: { __html: \"<b>x</b>\" } };",
    "obj.__proto__.polluted = true;",
    "other.postMessage(payload, \"*\");",
    "const policy = \"content-security-policy default-src 'self' 'unsafe-inline'\";",
    "// eval(\"nope\")",
    "/*",
    "eval(\"hidden\")",
    "*/",
  ];
  return `${lines.join("\n")}\n`;
}

/** Byte-for-byte sample page. It has no secret-shaped text. */
export function sampleIndexHtml(): string {
  return [
    "<!doctype html>",
    "<html>",
    "<body>",
    "<div id=\"out\"></div>",
    "<script>",
    "document.getElementById(\"out\").innerHTML = location.search;",
    "eval(\"1\");",
    "setTimeout(\"alert(1)\", 1);",
    "window.location = req.query.next;",
    "</script>",
    "<button onclick=\"go()\">Go</button>",
    "<a href=\"javascript:alert(1)\">x</a>",
    "<img src=\"http://cdn.example/a.png\">",
    "<script>",
    "document.cookie = \"session=abc\";",
    "localStorage.setItem(\"api_key\", \"abc\");",
    "</script>",
    "<!-- eval(\"hidden\") -->",
    "</body>",
    "</html>",
    "",
  ].join("\n");
}
