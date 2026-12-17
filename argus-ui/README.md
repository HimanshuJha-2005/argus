# Argus landing page

Run these commands from `argus-ui` with Node.js and npm installed.

```sh
npm ci
npm run dev
```

Open [the local preview](http://127.0.0.1:4000/). The page uses built-in examples and local fonts. No running Collector is required.

## Local setup guide

Open [Python setup](http://127.0.0.1:4000/quickstart?runtime=python) or [Java setup](http://127.0.0.1:4000/quickstart?runtime=java). Vite serves both paths from the same app. A static preview server needs to return `index.html` for `/quickstart` on direct visits and reloads.

The Runtime Console screenshots show the console from commit `64385c8` connected to a local Collector during six requests to three FastAPI sample Endpoints. The landing page loads local WebP files and does not poll a Collector.

## Verify changes

```sh
npm run build
npm test
```

The build writes to `dist/`. The browser tests start their own loopback server and use an installed copy of Chrome. Set `CHROME_PATH` to the browser executable if Chrome is in a nonstandard location.

The tests cover theme persistence, motion and reduced motion, responsive navigation, interactive examples, and clipboard feedback. Neither command deploys the site.
