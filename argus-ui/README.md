# Argus landing page

Run these commands from `argus-ui` with Node.js and npm installed.

```sh
npm ci
npm run dev
```

Open [the local preview](http://127.0.0.1:4000/). The page uses built-in examples and local fonts. No running Collector is required.

## Verify changes

```sh
npm run build
npm test
```

The build writes to `dist/`. The browser tests start their own loopback server and use an installed copy of Chrome. Set `CHROME_PATH` to the browser executable if Chrome is in a nonstandard location.

The tests cover theme persistence, motion and reduced motion, responsive navigation, interactive examples, and clipboard feedback. Neither command deploys the site.
