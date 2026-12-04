# Password Strength Checker

A private, browser-only educational password security dashboard built with HTML, CSS, and vanilla JavaScript.

## Run locally

No build step or dependency installation is required.

1. Open `index.html` directly in a modern browser.
2. Alternatively, serve the folder with:

   ```bash
   python -m http.server 8080
   ```

3. Visit `http://localhost:8080`.

## Features

- Live 0–100 educational strength score
- Common-password, sequence, repetition, character-diverse, and personal-pattern checks
- Dynamic weaknesses and recommendations
- Character and detected-pattern metrics
- Educational entropy approximation
- Secure local password generator using `crypto.getRandomValues`
- Clipboard copy and transfer-to-analyzer controls
- Privacy notice and reset control
- Responsive layout and keyboard-accessible controls

## Test examples

Try:

- `123456`
- `password123`
- `P@ssw0rd123`
- `BlueSky2026!`
- `aaaaaaaaaaaaaaaaaaaa`
- `Violet-River-Glass-73!Cedar`
- `q8#Lm2!vR9@xP4$kT7&zN`

Also test an empty input, one-character passwords, very long inputs, Unicode characters, spaces, symbols-only passwords, and repeated patterns.

## Scoring caveat

The score is an educational heuristic, not a mathematical prediction of cracking resistance. Entropy is approximated with:

`password length × log2(assumed character pool size)`

The approximation assumes independently and randomly selected characters. Real guessing attacks use dictionaries and probability models, so no automated local checker can guarantee that a password is safe.

## Privacy

All analysis and generation occurs locally in the browser. The application does not transmit passwords, use analytics, call password-checking APIs, or use cookies, local storage, or session storage. Never enter a password that is currently used for an important account in a demonstration.

## Deploy

Upload `index.html`, `style.css`, and `script.js` to any static web host. There is no backend or build process.
