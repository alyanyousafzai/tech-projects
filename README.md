# Alyan's Projects

Static portfolio landing page for the applications in this directory. The portal uses HTML, CSS, and vanilla JavaScript; it has no build step or runtime dependencies.

## Project routes

- `/password-strenght-checker/` redirects to the existing `password-strength-checker/` folder. The requested URL contains a spelling mismatch; the original project folder is preserved.
- The project card links directly to `/ResumePulse/`, preserving the published folder's casing on case-sensitive hosts.
- `/reumepulse/` (the misspelled URL) redirects to `/ResumePulse/` through a static alias page, so it works even when the host ignores `_redirects`. `_redirects` also provides permanent redirects on Netlify and Cloudflare Pages.
- `/pishguard/` loads the existing `pishguard/` folder directly.

All three applications have static HTML entry points and no required backend or build process. ResumePulse loads Tailwind CSS, Font Awesome, Google Fonts, and html2pdf.js from external CDNs. PishGuard's optional external reputation check is not configured; its local URL checks remain available.

Existing issue found during browser verification: ResumePulse raises a `ReferenceError` for an undefined `samplePreset` during first-load initialization when there is no saved resume in local storage. Its project source was left unchanged to preserve the existing application; this should be fixed in that app before relying on its editor.

`profile.jpeg` in the site root is the portrait used in the portal's hero artwork.

## Deploy

Publish this directory as the static site's document root and connect `projects.alyanyousafzai.com` to that site's hosting provider. Configure the provider's DNS instructions for the subdomain, then enable HTTPS. Keep the directory structure intact so the project routes, relative assets, and redirect pages resolve correctly. No domain or DNS changes are made by this project.

Netlify and Cloudflare Pages support the included `_redirects` file. The `/reumepulse/` static alias also works on hosts that ignore it. Keep the existing `ResumePulse/` directory casing because some hosts use case-sensitive paths. No build command is needed.

The GitHub profile links are intentionally hidden until a verified profile is configured: set `GITHUB_PROFILE_URL` in `assets/js/main.js` to the actual profile URL.
