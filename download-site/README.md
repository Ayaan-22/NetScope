# NetScope Download Center

This static site serves the portable Windows release and previews the NetScope
application with synthetic report data. The site is self-contained in `dist/`.

To preview from this directory, run:

```powershell
py -3.11 -m http.server 8790 --bind 127.0.0.1 --directory dist
```

Open `http://127.0.0.1:8790`.

When preparing a new release, place its ZIP and SHA-256 file in
`dist/downloads/`. Update the download links, version, size, and digest in
`src/index.html` and `build.py`, then run `python build.py` to regenerate
`dist/index.html`, `dist/robots.txt`, and `dist/sitemap.xml`. Check that a
browser downloads the ZIP and that its hash matches the value shown on the
site. The rest of the site uses HTML, CSS, and vanilla JavaScript.

## SEO & Deployment URL Configuration

Canonical URLs, Open Graph / Twitter URLs, `robots.txt`, `sitemap.xml`, and
JSON-LD structured data are injected at build time from environment variables
so no deployment URL is hardcoded in the repository:

- `SITE_URL` — explicit canonical URL (takes highest priority)
- `GITHUB_PAGES_URL` — populated automatically in `.github/workflows/pages.yml`
- `VERCEL_PROJECT_PRODUCTION_URL` / `VERCEL_URL` — populated automatically by Vercel

See `.env.example` for reference.
