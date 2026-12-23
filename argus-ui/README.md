# Argus landing page

Run these commands from `argus-ui` with Node.js and npm installed.

```sh
npm ci
npm run dev
```

Open [the local preview](http://127.0.0.1:4000/). The page uses built-in examples and local fonts. No running Collector is required.

## Local setup guide

Open [Python setup](http://127.0.0.1:4000/quickstart?runtime=python) or [Java setup](http://127.0.0.1:4000/quickstart?runtime=java). Vite serves both paths from the same app. A static preview server needs to return `index.html` for `/quickstart` on direct visits and reloads.

All code samples, runtime metrics, and OpenAPI diff examples are verified local CLI runs compiled into static UI state; the landing page does not poll a Collector.

## Verify changes

```sh
npm run build
npm test
```

The build writes to `dist/`. The browser tests start their own loopback server and use an installed copy of Chrome. Set `CHROME_PATH` to the browser executable if Chrome is in a nonstandard location.

The tests verify the hero ASCII field (and `prefers-reduced-motion` pause), search jump menu, interactive SVG system map, Graphite schema mapping elbows, verified finding tabs, clipboard copy states, zero horizontal overflow across viewports (`320px` to `1920px`), and `/quickstart` query persistence. Neither command deploys the site.
