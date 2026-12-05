# Frontend: Email Forensics Dashboard

React 19 + TypeScript single-page app for the email forensics platform. See the [root README](../README.md) for the full project.

## Pages

| Route | Page |
| --- | --- |
| `/` | Dashboard: stats, risk overview, `.eml` upload and IMAP fetch |
| `/cases` | All cases |
| `/case/:id` | Case detail: headers, hop map (Leaflet), SPF/DKIM/DMARC, risk breakdown, custody trail |
| `/case/:id/soc` | SOC Hub: extended analysis and legal/response exports |
| `/graph` | Campaign attribution graph (Cytoscape) |
| `/reports` | Forensic reports |

## Development

```bash
npm install
npm run dev      # http://localhost:5173
npm run build    # type-check and production build
npm run lint     # oxlint
```

The app calls the FastAPI backend at `http://localhost:8000/api` by default. Set `VITE_API_URL` in a `.env` file to use another backend.

**Stack:** React 19, React Router 7, Vite, Tailwind CSS 4, Axios, Recharts, Leaflet / react-leaflet, Cytoscape, date-fns, Lucide icons.
