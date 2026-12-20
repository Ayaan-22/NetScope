"""Build SEO-optimized static HTML, robots.txt, and sitemap.xml into dist/."""

from __future__ import annotations

import datetime as dt
import html
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_DIR = ROOT / "src"
DIST_DIR = ROOT / "dist"

DEFAULT_VERIFICATION = "3zCPPJOKAet2D_y2Cp_ZQlfQMbExNfv8vYU0je-PF7I"
REPO_URL = "https://github.com/Ayaan-22/NetScope"
VERSION = "2.1.0"
ZIP_FILENAME = f"NetScope-{VERSION}-windows-x64.zip"
ZIP_SIZE = "13.9 MB"


def resolve_site_url() -> str:
    """Resolve the canonical site URL from environment variables without trailing slash."""
    raw = (
        os.environ.get("SITE_URL")
        or os.environ.get("GITHUB_PAGES_URL")
        or os.environ.get("VERCEL_PROJECT_PRODUCTION_URL")
        or os.environ.get("VERCEL_URL")
        or ""
    ).strip()
    if not raw:
        return ""
    if not raw.startswith(("http://", "https://")):
        raw = f"https://{raw}"
    return raw.rstrip("/")


def build_json_ld(site_url: str) -> str:
    """Build Schema.org JSON-LD graph for WebSite, WebPage, Person, SoftwareApplication, and FAQPage."""
    base_url = f"{site_url}/" if site_url else ""
    base_id = base_url

    website: dict[str, object] = {
        "@type": "WebSite",
        "@id": f"{base_id}#website",
        "name": "NetScope Download Center",
        "description": "Official download center for NetScope, a portable Windows network scanner.",
        "inLanguage": "en",
        "publisher": {"@id": f"{base_id}#person"},
    }
    if base_url:
        website["url"] = base_url

    person: dict[str, object] = {
        "@type": "Person",
        "@id": f"{base_id}#person",
        "name": "Ayaan Irfan",
        "sameAs": ["https://github.com/Ayaan-22"],
    }

    software: dict[str, object] = {
        "@type": "SoftwareApplication",
        "@id": f"{base_id}#software",
        "name": "NetScope",
        "description": (
            "Open-source portable Windows network scanner for device discovery, "
            "open port review, and potential CVE matches in a local control center."
        ),
        "applicationCategory": "SecurityApplication",
        "operatingSystem": "Windows 10, Windows 11",
        "softwareVersion": VERSION,
        "fileSize": ZIP_SIZE,
        "license": f"{REPO_URL}/blob/main/LICENSE",
        "offers": {
            "@type": "Offer",
            "price": "0",
            "priceCurrency": "USD",
        },
        "author": {"@id": f"{base_id}#person"},
        "isPartOf": {"@id": f"{base_id}#website"},
    }
    if base_url:
        software["url"] = base_url
        software["downloadUrl"] = f"{site_url}/downloads/{ZIP_FILENAME}"
        software["screenshot"] = f"{site_url}/assets/overview-control-center.webp"

    webpage: dict[str, object] = {
        "@type": "WebPage",
        "@id": f"{base_id}#webpage",
        "name": "NetScope Windows Network Scanner | Download Center",
        "description": (
            "Download NetScope, a portable Windows network scanner for device discovery, "
            "open port review, and potential CVE matches in a local control center."
        ),
        "inLanguage": "en",
        "isPartOf": {"@id": f"{base_id}#website"},
        "about": {"@id": f"{base_id}#software"},
    }
    if base_url:
        webpage["url"] = base_url
        webpage["primaryImageOfPage"] = f"{site_url}/assets/og-image.png"

    faq = {
        "@type": "FAQPage",
        "@id": f"{base_id}#faq",
        "isPartOf": {"@id": f"{base_id}#webpage"},
        "mainEntity": [
            {
                "@type": "Question",
                "name": "Do I need Python or Nmap?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        "Python comes with the Windows ZIP. Nmap is optional and can add "
                        "service and version details when installed separately."
                    ),
                },
            },
            {
                "@type": "Question",
                "name": "Where are reports stored?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        "By default, reports and logs stay under %LOCALAPPDATA%\\NetScope on your PC."
                    ),
                },
            },
            {
                "@type": "Question",
                "name": "Is the executable signed?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": (
                        "This release is unsigned. The download checksum lets you compare "
                        "your ZIP with the file distributed here."
                    ),
                },
            },
        ],
    }

    payload = {
        "@context": "https://schema.org",
        "@graph": [website, webpage, person, software, faq],
    }
    rendered = json.dumps(payload, indent=2)
    return "\n".join(f"  {line}" for line in rendered.splitlines())


def build() -> None:
    site_url = resolve_site_url()
    verification = os.environ.get("GOOGLE_SITE_VERIFICATION", DEFAULT_VERIFICATION).strip()

    verification_tag = (
        f'<meta name="google-site-verification" content="{html.escape(verification, quote=True)}">'
        if verification
        else ""
    )
    canonical_tag = (
        f'<link rel="canonical" href="{html.escape(site_url, quote=True)}/">'
        if site_url
        else ""
    )
    og_url_tag = (
        f'<meta property="og:url" content="{html.escape(site_url, quote=True)}/">'
        if site_url
        else ""
    )
    og_image_url = (
        f"{html.escape(site_url, quote=True)}/assets/og-image.png"
        if site_url
        else "./assets/og-image.png"
    )

    DIST_DIR.mkdir(parents=True, exist_ok=True)

    index_tpl = (SRC_DIR / "index.html").read_text(encoding="utf-8")
    replacements = {
        "  {{GOOGLE_SITE_VERIFICATION_TAG}}\n": f"  {verification_tag}\n" if verification_tag else "",
        "  {{CANONICAL_TAG}}\n": f"  {canonical_tag}\n" if canonical_tag else "",
        "  {{OG_URL_TAG}}\n": f"  {og_url_tag}\n" if og_url_tag else "",
        "{{OG_IMAGE_URL}}": og_image_url,
        "{{JSON_LD}}": build_json_ld(site_url),
    }
    index_out = index_tpl
    for key, value in replacements.items():
        index_out = index_out.replace(key, value)
    (DIST_DIR / "index.html").write_text(index_out, encoding="utf-8")

    robots_tpl = (SRC_DIR / "robots.txt").read_text(encoding="utf-8")
    sitemap_line = f"\nSitemap: {site_url}/sitemap.xml\n" if site_url else ""
    robots_out = robots_tpl.replace("{{SITEMAP_LINE}}", sitemap_line)
    (DIST_DIR / "robots.txt").write_text(robots_out, encoding="utf-8")

    sitemap_tpl = (SRC_DIR / "sitemap.xml").read_text(encoding="utf-8")
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    if site_url:
        url_entries = (
            "  <url>\n"
            f"    <loc>{html.escape(site_url)}/</loc>\n"
            f"    <lastmod>{today}</lastmod>\n"
            "    <changefreq>monthly</changefreq>\n"
            "    <priority>1.0</priority>\n"
            "  </url>\n"
        )
    else:
        url_entries = ""
    sitemap_out = sitemap_tpl.replace("{{URL_ENTRIES}}", url_entries)
    (DIST_DIR / "sitemap.xml").write_text(sitemap_out, encoding="utf-8")


if __name__ == "__main__":
    build()
