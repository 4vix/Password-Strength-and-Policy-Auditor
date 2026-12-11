const COMMON_BLOCKLIST = new Set([
  "123456",
  "123456789",
  "password",
  "password1",
  "password123",
  "qwerty",
  "abc123",
  "letmein",
  "welcome",
  "welcome123",
  "admin",
  "iloveyou",
  "monkey",
  "dragon"
]);

const WORD_POOL = [
  "river",
  "lantern",
  "orbit",
  "cedar",
  "harbor",
  "quartz",
  "summit",
  "meadow",
  "cobalt",
  "falcon",
  "breeze",
  "anchor",
  "velvet",
  "canyon",
  "ember",
  "polaris"
];

let latestBatchRows = [];

function analyzeCharacterClasses(password) {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 32;

  return { hasLower, hasUpper, hasDigit, hasSymbol, poolSize };
}

function estimateEntropy(password, poolSize) {
  if (!password || poolSize === 0) return 0;
  return Number((password.length * Math.log2(poolSize)).toFixed(2));
}

function auditPassword(password) {
  const { hasLower, hasUpper, hasDigit, hasSymbol, poolSize } = analyzeCharacterClasses(password);
  const entropy = estimateEntropy(password, poolSize);
  const issues = [];

  if (!password) {
    return {
      password,
      length: 0,
      poolSize: 0,
      entropy: 0,
      rating: "Weak",
      issues: ["No password entered"],
      classes: { hasLower, hasUpper, hasDigit, hasSymbol }
    };
  }

  if (COMMON_BLOCKLIST.has(password.toLowerCase())) {
    issues.push("Matches a common password blocklist entry");
  }

  if (password.length < 12) {
    issues.push(`Length is ${password.length} characters (12+ recommended)`);
  }

  if (/(19|20)\d{2}/.test(password)) {
    issues.push("Contains a predictable year pattern (19xx or 20xx)");
  }

  if (/(.)\1{2,}/.test(password)) {
    issues.push("Contains 3 or more repeated characters in a row");
  }

  let rating = "Strong";
  if (COMMON_BLOCKLIST.has(password.toLowerCase()) || entropy < 40) {
    rating = "Weak";
  } else if (issues.length > 0 || entropy < 60) {
    rating = "Moderate";
  }

  return {
    password,
    length: password.length,
    poolSize,
    entropy,
    rating,
    issues,
    classes: { hasLower, hasUpper, hasDigit, hasSymbol }
  };
}

function generatePassphrase(wordCount = 4) {
  const randomBytes = new Uint32Array(wordCount);
  window.crypto.getRandomValues(randomBytes);

  const words = [];
  for (let i = 0; i < wordCount; i++) {
    const word = WORD_POOL[randomBytes[i] % WORD_POOL.length];
    words.push(word);
  }

  const numberByte = new Uint32Array(1);
  window.crypto.getRandomValues(numberByte);
  const suffix = (numberByte[0] % 90) + 10;

  return `${words.join("-")}-${suffix}`;
}

function applyRatingClass(element, rating) {
  element.classList.remove("rating-weak", "rating-moderate", "rating-strong");
  element.textContent = rating;
  if (rating === "Weak") element.classList.add("rating-weak");
  else if (rating === "Moderate") element.classList.add("rating-moderate");
  else element.classList.add("rating-strong");
}

function renderSingleAudit() {
  const inputEl = document.getElementById("single-password");
  const result = auditPassword(inputEl.value);

  applyRatingClass(document.getElementById("single-rating"), result.rating);
  document.getElementById("single-entropy").textContent = `${result.entropy} bits`;
  document.getElementById("single-length").textContent = `${result.length} chars`;
  document.getElementById("single-pool").textContent = String(result.poolSize);

  const meterEl = document.getElementById("entropy-bar");
  const pct = Math.min(100, Math.round((result.entropy / 90) * 100));
  meterEl.style.width = `${pct}%`;
  meterEl.style.backgroundColor =
    result.rating === "Strong"
      ? "var(--strong)"
      : result.rating === "Moderate"
        ? "var(--moderate)"
        : "var(--weak)";

  const findingsEl = document.getElementById("single-findings");
  findingsEl.innerHTML = "";

  if (!result.password) {
    const li = document.createElement("li");
    li.className = "finding-item";
    li.textContent = "Enter a synthetic test string or click a preset to inspect policy findings.";
    findingsEl.appendChild(li);
  } else if (result.issues.length === 0) {
    const li = document.createElement("li");
    li.className = "finding-item pass";
    li.textContent = "Meets length, entropy, blocklist, and pattern checks.";
    findingsEl.appendChild(li);
  } else {
    result.issues.forEach((issue) => {
      const li = document.createElement("li");
      li.className = "finding-item issue";
      li.textContent = issue;
      findingsEl.appendChild(li);
    });
  }

  const classContainer = document.getElementById("char-classes");
  classContainer.innerHTML = "";
  const classDefs = [
    ["Lowercase (a-z)", result.classes.hasLower],
    ["Uppercase (A-Z)", result.classes.hasUpper],
    ["Digits (0-9)", result.classes.hasDigit],
    ["Symbols", result.classes.hasSymbol]
  ];

  classDefs.forEach(([label, active]) => {
    const span = document.createElement("span");
    span.className = `class-tag ${active ? "active" : ""}`;
    span.textContent = label;
    classContainer.appendChild(span);
  });
}

function runBatchAudit() {
  const rawLines = document
    .getElementById("batch-input")
    .value.split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  latestBatchRows = rawLines.map((line) => auditPassword(line));

  const tbody = document.getElementById("batch-results");
  tbody.innerHTML = "";

  let weakCount = 0;
  let moderateCount = 0;
  let strongCount = 0;

  latestBatchRows.forEach((row) => {
    if (row.rating === "Weak") weakCount++;
    else if (row.rating === "Moderate") moderateCount++;
    else strongCount++;

    const tr = document.createElement("tr");

    const sampleTd = document.createElement("td");
    const codeEl = document.createElement("code");
    codeEl.className = "sample-code";
    codeEl.textContent = row.password;
    sampleTd.appendChild(codeEl);

    const lenTd = document.createElement("td");
    lenTd.textContent = `${row.length}`;

    const entTd = document.createElement("td");
    entTd.textContent = `${row.entropy} bits`;

    const ratingTd = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "rating-pill";
    applyRatingClass(badge, row.rating);
    ratingTd.appendChild(badge);

    const issuesTd = document.createElement("td");
    issuesTd.textContent = row.issues.length ? row.issues.join("; ") : "No policy issues detected";

    tr.append(sampleTd, lenTd, entTd, ratingTd, issuesTd);
    tbody.appendChild(tr);
  });

  document.getElementById("batch-summary").textContent =
    `Total: ${latestBatchRows.length} | Weak: ${weakCount} | Moderate: ${moderateCount} | Strong: ${strongCount}`;
}

function escapeCsvCell(value) {
  const str = String(value).replace(/"/g, '""');
  return `"${str}"`;
}

function exportBatchCsv() {
  if (latestBatchRows.length === 0) {
    runBatchAudit();
  }
  const headers = ["Sample", "Length", "EntropyBits", "Rating", "Findings"];
  const lines = [
    headers.join(","),
    ...latestBatchRows.map((r) =>
      [
        escapeCsvCell(r.password),
        r.length,
        r.entropy,
        escapeCsvCell(r.rating),
        escapeCsvCell(r.issues.length ? r.issues.join(" | ") : "OK")
      ].join(",")
    )
  ];

  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "password-audit-report.csv";
  link.click();
  URL.revokeObjectURL(url);
}

async function runHashBenchmark() {
  const encoder = new TextEncoder();
  const secretText = document.getElementById("timing-password").value || "TestSecret";
  const secretBytes = encoder.encode(secretText);

  const shaIterations = Math.max(100, Number(document.getElementById("sha-count").value) || 50000);
  const pbkdf2Iterations = Math.max(1000, Number(document.getElementById("pbkdf2-count").value) || 100000);

  // 1. Repeated SHA-256 benchmark
  const shaStart = performance.now();
  let digest = secretBytes;
  for (let i = 0; i < shaIterations; i++) {
    const hashBuffer = await window.crypto.subtle.digest("SHA-256", digest);
    digest = new Uint8Array(hashBuffer);
  }
  const shaElapsed = performance.now() - shaStart;
  const shaPerSec = Math.round((shaIterations / shaElapsed) * 1000);

  document.getElementById("sha-time").textContent = `${shaElapsed.toFixed(1)} ms`;
  document.getElementById("sha-rate").textContent =
    `~${shaPerSec.toLocaleString()} hashes/sec across ${shaIterations.toLocaleString()} runs`;

  // 2. PBKDF2-HMAC-SHA256 benchmark
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const pbkdf2Start = performance.now();
  const keyMaterial = await window.crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  await window.crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: pbkdf2Iterations,
      hash: "SHA-256"
    },
    keyMaterial,
    256
  );
  const pbkdf2Elapsed = performance.now() - pbkdf2Start;

  document.getElementById("pbkdf2-time").textContent = `${pbkdf2Elapsed.toFixed(1)} ms`;
  document.getElementById("pbkdf2-rate").textContent =
    `1 derivation at ${pbkdf2Iterations.toLocaleString()} iterations (salted)`;
}

function setupTabs() {
  const buttons = document.querySelectorAll(".tab-btn");
  const panels = document.querySelectorAll(".tab-panel");

  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = `tab-${btn.dataset.tab}`;

      buttons.forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      panels.forEach((p) => p.classList.remove("active"));

      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      document.getElementById(targetId).classList.add("active");
    });
  });
}

function init() {
  setupTabs();

  const passwordInput = document.getElementById("single-password");
  passwordInput.addEventListener("input", renderSingleAudit);

  document.getElementById("toggle-visibility").addEventListener("click", (e) => {
    const isPassword = passwordInput.type === "password";
    passwordInput.type = isPassword ? "text" : "password";
    e.target.textContent = isPassword ? "Hide" : "Show";
  });

  document.querySelectorAll("[data-preset]").forEach((chip) => {
    chip.addEventListener("click", () => {
      passwordInput.value = chip.dataset.preset;
      renderSingleAudit();
    });
  });

  document.getElementById("generate-passphrase").addEventListener("click", () => {
    passwordInput.value = generatePassphrase(4);
    renderSingleAudit();
  });

  document.getElementById("run-batch-btn").addEventListener("click", runBatchAudit);
  document.getElementById("export-csv-btn").addEventListener("click", exportBatchCsv);
  document.getElementById("run-benchmark-btn").addEventListener("click", runHashBenchmark);

  renderSingleAudit();
  runBatchAudit();
}

document.addEventListener("DOMContentLoaded", init);