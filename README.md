# NeuroShield — AI Security Dashboard Prototype

NeuroShield is a React + TypeScript + Vite prototype for analyzing AI interactions for common security risks. The Interaction Analyzer includes a local, deterministic rule-based scanner for prompt injection, jailbreak attempts, prompt extraction, sensitive-data disclosure, malicious-code requests, SQL injection, command injection, data exfiltration, role manipulation, and indirect prompt injection.

> **Prototype / security notice:** Findings are heuristic indicators, not proof of exploitability or safety. The local scanner can produce false positives and false negatives. Do not use it as the sole protection for a production AI system, and do not enter real credentials, secrets, or personal data into demo scans.

## Requirements

- Node.js 20.19+ or 22.12+
- npm 10+
- Git (for source control)

## Run locally

```bash
git clone https://github.com/YOUR-USERNAME/neuroshield.git
cd neuroshield
npm ci
npm run dev
```

Open the local URL printed by Vite (the project defaults to port `8443`).

## Available scripts

```bash
npm run dev       # start the development server
npm run build     # create the production build in dist/
npm run preview   # preview the production build locally
npm run format    # format source files with oxfmt
```

## Prototype mode and backend

The Interaction Analyzer can run without a backend using its local heuristic scanner. Dashboard features outside the local analyzer may require the companion API server.

To configure an API server, copy `.env.example` to `.env` and set the API origin:

```dotenv
VITE_API_BASE=http://localhost:4000
```

When `VITE_API_BASE` is empty, the frontend uses same-origin `/api` requests; Vite proxies these requests to `http://localhost:4000` during development. The companion backend is not included in this repository, so API-backed features will not work until you provide and run that service.

Never commit `.env` or real API keys. Only `.env.example` belongs in Git.

## Repository structure

```text
neuroshield/
├── .github/workflows/ci.yml
├── public/                 # Static assets
├── src/                    # React application and analyzer
│   ├── api.js              # Optional backend API client
│   ├── securityAnalyzer.ts # Local rule-based security analyzer
│   ├── App.tsx             # Application UI
│   ├── main.tsx            # React entry point
│   └── index.css           # Global styles
├── .env.example            # Safe environment-variable template
├── .gitignore
├── index.html
├── package.json
├── package-lock.json
├── tsconfig.json
├── vite.config.ts
└── vercel.json             # Optional Vercel deployment configuration
```

## Deploy

The frontend can be deployed to a static hosting provider such as Vercel:

1. Push this repository to GitHub.
2. Import the repository into Vercel.
3. Set the framework preset to **Vite** (normally detected automatically).
4. Set the build command to `npm run build` and output directory to `dist` (already described in `vercel.json`).
5. If using the companion backend, configure `VITE_API_BASE` in the hosting provider's environment settings.

## GitHub upload

Create an empty GitHub repository named `neuroshield`, then run these commands from this folder:

```bash
git init
git add .
git commit -m "Initial NeuroShield prototype"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/neuroshield.git
git push -u origin main
```

Replace `YOUR-USERNAME` with your GitHub username. If Git reports that `origin` already exists, use `git remote set-url origin https://github.com/YOUR-USERNAME/neuroshield.git`.

## Limitations

- The local analyzer is rule-based and is intended for demonstrations and controlled testing.
- A pattern match is not confirmation that an attack succeeded.
- The frontend repository does not contain the companion API/backend or a production AI model.
- Production deployment needs server-side validation, authentication, authorization, rate limiting, secure logging, privacy controls, and independent security testing.

## Responsible use

Use NeuroShield only with systems and data you own or are authorized to assess. Keep test inputs synthetic and verify results manually.
