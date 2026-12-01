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
`dist/index.html`. Check that a browser downloads the ZIP and that its hash
matches the value shown on the site. The rest of the site uses HTML, CSS, and
vanilla JavaScript.
