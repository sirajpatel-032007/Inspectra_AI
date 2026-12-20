# Inspectra AI - Paste a link. Find every bug.

Setup (needs Node.js 18+):
    npm install
    npx playwright install chromium
    npm start
Open http://localhost:3000

Optional AI summary (Claude): set ANTHROPIC_API_KEY before npm start
    Windows:  set ANTHROPIC_API_KEY=your_key
    Mac/Linux: export ANTHROPIC_API_KEY=your_key

Demo tip: scan a test page you made with deliberate bugs (broken image, console.error, fake key like AIza + 35 chars).

Local test page: private/local addresses are blocked for safety. To scan your own localhost page:
    Windows:  set ALLOW_LOCAL=1
    Mac/Linux: export ALLOW_LOCAL=1
