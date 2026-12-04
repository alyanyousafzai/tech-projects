(() => {
  "use strict";

  const commonPasswords = [
    "password", "password1", "password12", "password123", "123456", "123456789",
    "12345678", "1234567", "12345", "qwerty", "admin", "welcome", "letmein",
    "iloveyou", "monkey", "dragon", "football", "master", "sunshine", "princess",
    "abc123", "qwerty123", "passw0rd", "p@ssw0rd"
  ];

  const elements = {
    input: document.getElementById("passwordInput"),
    toggle: document.getElementById("togglePassword"),
    clear: document.getElementById("clearButton"),
    paste: document.getElementById("pasteButton"),
    reset: document.getElementById("resetButton"),
    score: document.getElementById("scoreValue"),
    classification: document.getElementById("classification"),
    meter: document.getElementById("strengthMeter"),
    meterFill: document.getElementById("meterFill"),
    entropy: document.getElementById("entropyValue"),
    entropyFill: document.getElementById("entropyFill"),
    weaknesses: document.getElementById("weaknessList"),
    recommendations: document.getElementById("recommendationList"),
    length: document.getElementById("metricLength"),
    lower: document.getElementById("metricLower"),
    upper: document.getElementById("metricUpper"),
    numbers: document.getElementById("metricNumbers"),
    symbols: document.getElementById("metricSymbols"),
    unique: document.getElementById("metricUnique"),
    repeated: document.getElementById("metricRepeated"),
    patterns: document.getElementById("metricPatterns"),
    lengthSlider: document.getElementById("lengthSlider"),
    lengthValue: document.getElementById("lengthValue"),
    generate: document.getElementById("generateButton"),
    copy: document.getElementById("copyButton"),
    use: document.getElementById("usePasswordButton"),
    generated: document.getElementById("generatedPassword"),
    copied: document.getElementById("copiedConfirmation"),
    categoryChecks: [...document.querySelectorAll(".category-check")]
  };

  function escapeHtml(value) {
    return value.replace(/[&<>"']/g, char => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
    })[char]);
  }

  function getAnalysis(password) {
    const rawChars = Array.from(password);
    const passwordForAnalysis = password.trim();
    const chars = Array.from(passwordForAnalysis);
    const length = chars.length;

    const lower = chars.filter(char => /[a-z]/.test(char)).length;
    const upper = chars.filter(char => /[A-Z]/.test(char)).length;
    const numbers = chars.filter(char => /[0-9]/.test(char)).length;
    const symbols = chars.filter(char => !/[a-zA-Z0-9]/.test(char) && !/\s/.test(char)).length;
    const uniqueCount = new Set(chars).size;

    let repeatedCount = 0;
    for (const char of chars) {
      if (chars.filter(item => item === char).length > 1) repeatedCount++;
    }

    return {
      rawChars, chars, password: passwordForAnalysis, length, lower, upper, numbers, symbols,
      uniqueCount, repeatedCount
    };
  }

  function normalizePassword(password) {
    return password.toLowerCase()
      .replace(/[@]/g, "a")
      .replace(/[0]/g, "o")
      .replace(/[1!]/g, "i")
      .replace(/[$]/g, "s")
      .replace(/[3]/g, "e")
      .replace(/[7]/g, "t");
  }

  function hasSequentialRun(password) {
    const sequences = [
      "0123456789", "9876543210", "abcdefghijklmnopqrstuvwxyz",
      "zyxwvutsrqponmlkjihgfedcba", "qwertyuiop", "poiuytrewq", "asdfghjkl", "lkjhgfdsa"
    ];
    const lower = password.toLowerCase();
    for (const sequence of sequences) {
      for (let i = 0; i <= sequence.length - 4; i++) {
        if (lower.includes(sequence.slice(i, i + 4))) return true;
      }
    }
    return false;
  }

  function detectPatterns(password) {
    const lower = password.toLowerCase();
    const normalized = normalizePassword(password);
    const patterns = [];

    if (hasSequentialRun(password)) patterns.push("sequence");
    if (/(.)\1{2,}/.test(password)) patterns.push("repeat");

    const repeatedPair = /^(.{2,5})\1{2,}$/.test(password);
    if (repeatedPair) patterns.push("short-pattern");

    const commonNames = ["john", "james", "mike", "mary", "alex", "sam", "sarah", "david", "chris"];
    if (commonNames.some(name => lower.includes(name))) patterns.push("personal-word");
    if (/^(?:19|20)\d{2}$/.test(password) || /(?:19|20)\d{2}/.test(password)) patterns.push("year");
    if (/(?:0[1-9]|1[0-2])[./-](?:0[1-9]|[12]\d|3[01])/.test(password)) patterns.push("date");
    if (/(password|p@ss|passw|admin|welcome|iloveyou|letmein)/i.test(normalized)) patterns.push("common-structure");

    for (const word of commonPasswords) {
      if (lower === word || lower.startsWith(word) || normalizePassword(word) === normalized) {
        patterns.push("common-password");
        break;
      }
    }

    return [...new Set(patterns)];
  }

  function calculateScore(analysis, patterns) {
    let lengthPoints = 0;
    if (analysis.length >= 20) lengthPoints = 30;
    else if (analysis.length >= 16) lengthPoints = 27;
    else if (analysis.length >= 12) lengthPoints = 22;
    else if (analysis.length >= 8) lengthPoints = 14;
    else if (analysis.length >= 6) lengthPoints = 8;
    else if (analysis.length >= 3) lengthPoints = 3;

    let diversityPoints = 0;
    const categories = [analysis.lower > 0, analysis.upper > 0, analysis.numbers > 0, analysis.symbols > 0].filter(Boolean).length;
    diversityPoints = categories * 5;
    if (analysis.uniqueCount >= 12) diversityPoints = Math.min(20, diversityPoints + 3);
    if (categories === 1) diversityPoints = Math.max(2, diversityPoints);

    let unpredictabilityPoints = 20;
    if (patterns.includes("sequence")) unpredictabilityPoints -= 10;
    if (patterns.includes("common-structure")) unpredictabilityPoints -= 8;
    if (patterns.includes("short-pattern")) unpredictabilityPoints -= 7;
    if (patterns.includes("personal-word") || patterns.includes("year") || patterns.includes("date")) unpredictabilityPoints -= 5;
    if (analysis.length === 0) unpredictabilityPoints = 0;

    let repetitionPoints = 10;
    if (/(.)\1{2,}/.test(analysis.password)) repetitionPoints -= 6;
    if (analysis.uniqueCount > 0 && analysis.uniqueCount / Math.max(analysis.length, 1) < 0.5) repetitionPoints -= 3;
    if (analysis.length > 0 && analysis.uniqueCount === 1) repetitionPoints = 0;

    let commonPoints = 20;
    if (patterns.includes("common-password")) commonPoints = 0;
    if (patterns.includes("common-structure")) commonPoints = Math.max(2, commonPoints - 12);

    let score = lengthPoints + diversityPoints + unpredictabilityPoints + repetitionPoints + commonPoints;

    if (patterns.includes("common-password")) score = Math.min(score, 18);
    if (analysis.length < 4) score = Math.min(score, 12);
    if (analysis.length === 0) score = 0;

    return Math.max(0, Math.min(100, Math.round(score)));
  }

  function getClassification(score) {
    if (score >= 80) return { name: "Very Strong", color: "#22c55e" };
    if (score >= 60) return { name: "Strong", color: "#86efac" };
    if (score >= 40) return { name: "Fair", color: "#f59e0b" };
    if (score >= 20) return { name: "Weak", color: "#f97316" };
    return { name: "Very Weak", color: "#ef4444" };
  }

  function estimateEntropy(analysis) {
    let poolSize = 0;
    if (analysis.lower) poolSize += 26;
    if (analysis.upper) poolSize += 26;
    if (analysis.numbers) poolSize += 10;
    if (analysis.symbols) poolSize += 32;
    if (!poolSize) return 0;
    return analysis.length * Math.log2(poolSize);
  }

  function createWeaknessItem(title, description, tone = "serious") {
    const icon = tone === "good"
      ? '<svg class="weakness-icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/></svg>'
      : '<svg class="weakness-icon" viewBox="0 0 24 24"><path d="M12 3 2.8 20h18.4L12 3Z"/><path d="M12 9v5M12 17h.01"/></svg>';
    return `<div class="weakness-item ${tone === "medium" ? "medium" : tone === "good" ? "good" : ""}">
      ${icon}<div><strong>${escapeHtml(title)}</strong><p>${escapeHtml(description)}</p></div>
    </div>`;
  }

  function updateAnalysis() {
    const password = elements.input.value;
    const analysis = getAnalysis(password);
    const patterns = detectPatterns(analysis.password);
    const score = calculateScore(analysis, patterns);
    const classification = getClassification(score);

    elements.score.textContent = String(score).padStart(2, "0");
    elements.classification.textContent = classification.name;
    elements.classification.style.color = classification.color;
    elements.meter.setAttribute("aria-valuenow", String(score));
    elements.meter.style.setProperty("--score-degrees", `${score * 3.6}deg`);
    elements.meterFill.style.background = `conic-gradient(${classification.color} ${score * 3.6}deg, transparent 0)`;

    const entropy = estimateEntropy(analysis);
    elements.entropy.textContent = `${Math.round(entropy)} bits`;
    elements.entropyFill.style.width = `${Math.min(100, entropy / 1.28)}%`;

    elements.length.textContent = analysis.length;
    elements.lower.textContent = analysis.lower;
    elements.upper.textContent = analysis.upper;
    elements.numbers.textContent = analysis.numbers;
    elements.symbols.textContent = analysis.symbols;
    elements.unique.textContent = analysis.uniqueCount;
    elements.repeated.textContent = Math.max(0, analysis.rawChars.length - analysis.uniqueCount);
    elements.patterns.textContent = patterns.length;

    const weaknesses = [];
    if (!analysis.password) {
      weaknesses.push(createWeaknessItem("Waiting for password", "Enter a password to begin local analysis.", "good"));
    } else {
      if (analysis.length < 8) weaknesses.push(createWeaknessItem("Password is too short", "Passwords with insufficient length provide fewer possible combinations."));
      else if (analysis.length < 12) weaknesses.push(createWeaknessItem("Limited length", "This password would benefit from additional unpredictable characters.", "medium"));
      if (patterns.includes("sequence")) weaknesses.push(createWeaknessItem("Predictable sequence detected", "Sequential characters make passwords easier to guess."));
      if (patterns.includes("common-password")) weaknesses.push(createWeaknessItem("Common password detected", "This password appears in or resembles a commonly used password."));
      else if (patterns.includes("common-structure")) weaknesses.push(createWeaknessItem("Common password pattern detected", "Common words, substitutions, or suffixes are widely recognized."));
      if (patterns.includes("repeat") || patterns.includes("short-pattern")) weaknesses.push(createWeaknessItem("Repeated characters detected", "Repetition reduces effective variety and may expose a predictable pattern."));
      if ([analysis.lower > 0, analysis.upper > 0, analysis.numbers > 0, analysis.symbols > 0].filter(Boolean).length < 3) {
        weaknesses.push(createWeaknessItem("Limited character diversity", "Consider using a longer combination of unpredictable words or characters.", "medium"));
      }
      if (patterns.includes("personal-word") || patterns.includes("year") || patterns.includes("date")) {
        weaknesses.push(createWeaknessItem("Personal-information-like pattern", "Names, years, and dates may be easy to guess. These are generic pattern checks, not claims about your identity.", "medium"));
      }
      if (weaknesses.length === 0) {
        weaknesses.push(createWeaknessItem("No major weaknesses detected", "No obvious weakness was found by this local checker. It cannot guarantee password safety."));
      }
    }
    elements.weaknesses.innerHTML = weaknesses.join("");

    const recommendations = [];
    if (!analysis.password) {
      recommendations.push("Prefer long, unique passwords.");
      recommendations.push("Consider using a password manager.");
      recommendations.push("Enable multifactor authentication wherever available.");
    } else {
      if (analysis.length < 16) recommendations.push("Increase your password length. Aim for at least 16 characters.");
      if (patterns.includes("sequence") || patterns.includes("common-structure") || patterns.includes("common-password")) {
        recommendations.push("Choose a completely different password rather than modifying a familiar one.");
        recommendations.push("Avoid keyboard sequences, common phrases, and predictable substitutions.");
      }
      if (patterns.includes("repeat") || patterns.includes("short-pattern")) recommendations.push("Use a more varied and unpredictable combination.");
      if (patterns.includes("personal-word") || patterns.includes("year") || patterns.includes("date")) recommendations.push("Avoid names, birthdays, and other predictable personal information.");
      if ([analysis.lower > 0, analysis.upper > 0, analysis.numbers > 0, analysis.symbols > 0].filter(Boolean).length < 3) recommendations.push("Use more varied character types when generating a password.");
      recommendations.push("Prefer long, unique passwords and consider using a password manager.");
      if (recommendations.length === 1) recommendations.push("Avoid reusing this password across websites.");
    }
    elements.recommendations.innerHTML = [...new Set(recommendations)].map(item => `<li>${escapeHtml(item)}</li>`).join("");
  }

  function secureRandomIndex(max) {
    if (max <= 0) throw new Error("Random range must be positive.");
    const limit = Math.floor(0x100000000 / max) * max;
    const buffer = new Uint32Array(1);
    do {
      crypto.getRandomValues(buffer);
    } while (buffer[0] >= limit);
    return buffer[0] % max;
  }

  function secureShuffle(items) {
    for (let i = items.length - 1; i > 0; i--) {
      const j = secureRandomIndex(i + 1);
      [items[i], items[j]] = [items[j], items[i]];
    }
    return items;
  }

  function generatePassword() {
    const length = Number(elements.lengthSlider.value);
    const categorySets = {
      upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      lower: "abcdefghijklmnopqrstuvwxyz",
      number: "0123456789",
      symbol: "!@#$%^&*()-_=+[]{};:,.?"
    };
    const selected = elements.categoryChecks
      .filter(check => check.checked)
      .map(check => ({ name: check.value, chars: categorySets[check.value] }));

    if (!selected.length) {
      elements.generated.textContent = "Select at least one category";
      elements.copied.textContent = "";
      return;
    }

    const allCharacters = selected.map(category => category.chars).join("");
    const passwordChars = selected.map(category =>
      category.chars[secureRandomIndex(category.chars.length)]
    );

    while (passwordChars.length < length) {
      passwordChars.push(allCharacters[secureRandomIndex(allCharacters.length)]);
    }

    elements.generated.textContent = secureShuffle(passwordChars).join("");
    elements.copied.textContent = "";
  }

  elements.input.addEventListener("input", updateAnalysis);
  elements.toggle.addEventListener("click", () => {
    const visible = elements.input.type === "text";
    elements.input.type = visible ? "password" : "text";
    elements.toggle.setAttribute("aria-pressed", String(!visible));
    elements.toggle.setAttribute("aria-label", visible ? "Show password" : "Hide password");
  });
  elements.clear.addEventListener("click", () => {
    elements.input.value = "";
    elements.input.focus();
    updateAnalysis();
  });
  elements.reset.addEventListener("click", () => {
    elements.input.value = "";
    elements.generated.textContent = "••••••••••••••••••••";
    elements.copied.textContent = "";
    elements.input.focus();
    updateAnalysis();
  });
  elements.paste.addEventListener("click", async () => {
    try {
      elements.input.value = await navigator.clipboard.readText();
      updateAnalysis();
      elements.input.focus();
    } catch {
      elements.input.focus();
      elements.input.select();
    }
  });

  elements.lengthSlider.addEventListener("input", () => {
    elements.lengthValue.textContent = elements.lengthSlider.value;
  });
  elements.lengthSlider.addEventListener("change", generatePassword);
  elements.categoryChecks.forEach(check => check.addEventListener("change", generatePassword));
  elements.generate.addEventListener("click", generatePassword);

  elements.copy.addEventListener("click", async () => {
    const password = elements.generated.textContent;
    if (!password || password.startsWith("•") || password === "Select at least one category") return;
    try {
      await navigator.clipboard.writeText(password);
      elements.copied.textContent = "Copied to clipboard";
    } catch {
      elements.copied.textContent = "Clipboard access unavailable";
    }
  });
  elements.use.addEventListener("click", () => {
    const password = elements.generated.textContent;
    if (!password || password.startsWith("•") || password === "Select at least one category") return;
    elements.input.value = password;
    elements.input.type = "password";
    elements.toggle.setAttribute("aria-pressed", "false");
    elements.toggle.setAttribute("aria-label", "Show password");
    updateAnalysis();
    elements.input.focus();
  });

  generatePassword();
  updateAnalysis();
})();
