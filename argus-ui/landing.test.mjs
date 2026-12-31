import assert from 'node:assert/strict'
import puppeteer from 'puppeteer-core'
import { createServer } from 'vite'

const VIEWPORTS = [
  { width: 320, height: 700 },
  { width: 375, height: 812 },
  { width: 768, height: 900 },
  { width: 1280, height: 800 },
  { width: 1440, height: 900 },
  { width: 1920, height: 1080 },
]

const server = await createServer({ server: { port: 0, strictPort: false, watch: null } })
let browser

try {
  await server.listen()
  browser = await puppeteer.launch({
    ...(process.env.CHROME_PATH
      ? { executablePath: process.env.CHROME_PATH }
      : { channel: 'chrome' }),
    ...(process.env.CI ? { args: ['--no-sandbox', '--disable-setuid-sandbox'] } : {}),
  })

  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))

  await page.evaluateOnNewDocument(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (value) => {
          if (window.denyCopy) throw Error('Denied')
          window.copied = value
        },
      },
    })
  })

  await page.setViewport({ width: 1440, height: 900 })
  await page.goto(server.resolvedUrls.local[0], { waitUntil: 'domcontentloaded' })
  await page.waitForSelector('h1')

  // 1. Copy & claim truthfulness invariants
  assert.equal(await page.$eval('h1', (el) => el.innerText.trim()), 'See what your APIs actually ship')
  assert.doesNotMatch(
    await page.$eval('body', (el) => el.innerText),
    /Runtime Console|Sign in|Log in|127\.0\.0\.1:4319/,
  )

  // 2. Hero ASCII canvas renders + stops cleanly under prefers-reduced-motion
  const canvasFrame = () => page.$eval('canvas.hero-field', (c) => c.toDataURL())
  const firstFrame = await canvasFrame()
  await page.waitForFunction(
    (prev) => document.querySelector('canvas.hero-field')?.toDataURL() !== prev,
    { timeout: 3000 },
    firstFrame,
  )
  await page.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'reduce' }])
  await new Promise((r) => setTimeout(r, 120))
  const reducedFrame = await canvasFrame()
  await new Promise((r) => setTimeout(r, 220))
  assert.equal(await canvasFrame(), reducedFrame)
  await page.emulateMediaFeatures([])

  // 3. Hero Java / Python CLI toggle + clipboard states
  assert.equal(
    await page.$eval('#hero-cli', (el) => el.innerText),
    'argus run --jar app.jar --contract openapi.json',
  )
  await page.click('.cli-runtime-tray button:nth-child(2)')
  assert.equal(
    await page.$eval('#hero-cli', (el) => el.innerText),
    'argus run --asgi app.main:app --contract openapi.json',
  )
  await page.click('button[aria-label="Copy CLI command"]')
  await page.waitForFunction(() => window.copied === 'argus run --asgi app.main:app --contract openapi.json')
  await page.waitForFunction(
    () => document.querySelector('button[aria-label="Copy CLI command"]')?.textContent?.trim() === 'Copied',
  )

  await page.evaluate(() => {
    window.denyCopy = true
  })
  await page.click('button[aria-label="Copy Quickstart commands"]')
  await page.waitForSelector('#quickstart .copy-feedback')
  assert.match(
    await page.$eval('#quickstart .copy-feedback', (el) => el.innerText.trim()),
    /Copy failed/,
  )
  await page.evaluate(() => {
    window.denyCopy = false
  })

  // 4. Header navigation links (without jump search box)
  assert.equal(await page.$('.jump-input'), null)
  const navLabels = await page.$$eval('.nav-links a', (els) => els.map((e) => e.innerText.trim()))
  assert.deepEqual(navLabels, ['Quickstart', 'Flow', 'Mapping', 'Benchmarks'])

  // 5. Interactive SVG system map (synchronized hover/click; starts all white)
  assert.equal((await page.$$('#system-map .map-node.active')).length, 0)
  assert.equal((await page.$$('#system-map .map-legend div.active')).length, 0)
  await page.click('#system-map .map-node:nth-of-type(2)')
  assert.equal((await page.$$('#system-map .map-node.active')).length, 2)
  assert.equal((await page.$$('#system-map .map-legend div.active')).length, 1)
  await page.click('#system-map .map-legend div:nth-child(2)')
  assert.equal((await page.$$('#system-map .map-node.active')).length, 1)
  assert.equal((await page.$$('#system-map .map-legend div.active')).length, 1)
  assert.match(
    await page.$eval('#system-map .map-legend div.active', (el) => el.innerText),
    /2\. Bounded Queue/,
  )

  // 6. Scroll reveal draws schema mapping elbows
  await page.$eval('#before-after .panel', (el) => el.scrollIntoView({ block: 'center' }))
  await page.waitForSelector('#before-after .panel.drawn', { timeout: 3000 })

  // 7. Verified failure modes 4-tab switcher
  const tabLabels = await page.$$eval('#moments [role="tab"]', (els) => els.map((e) => e.innerText.trim()))
  assert.deepEqual(tabLabels, ['PetClinic 400', 'FastAPI 422', 'Secret masking', 'Burst saturation'])
  await page.click('#moments [role="tab"]:nth-child(2)')
  assert.match(await page.$eval('#moments .moment-code', (el) => el.innerText), /conduit-fastapi/)
  await page.click('#moments [role="tab"]:nth-child(4)')
  assert.match(await page.$eval('#moments .moment-code', (el) => el.innerText), /473 telemetry events/)

  // 8. Benchmarks table values & inline Quickstart PowerShell ";" toggle
  const benchText = await page.$eval('#benchmarks .api-table', (el) => el.innerText)
  assert.match(benchText, /-0\.513 ms p50/)
  assert.match(benchText, /45\.569 µs/)
  assert.match(benchText, /80,477 reqs/)
  assert.match(await page.$eval('#quickstart .close-screen', (el) => el.innerText), /175 tests passing/)

  await page.click('#quickstart [aria-label="Shell"] button:nth-child(2)')
  const psSnippet = await page.$eval('#quickstart .close-pre', (el) => el.innerText)
  assert.match(psSnippet, /Activate\.ps1/)
  assert.match(psSnippet, /argus status --service my-service; argus gate --service my-service --contract openapi\.json/)

  // 9. Zero horizontal overflow & no clipped hero cards across mobile, tablet, and desktop widths
  for (const vp of VIEWPORTS) {
    await page.setViewport(vp)
    await new Promise((r) => setTimeout(r, 80))
    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }))
    assert.equal(overflow.scrollWidth, overflow.clientWidth, `Horizontal overflow at ${vp.width}px`)

    const clipped = await page.evaluate(() => {
      const vw = window.innerWidth
      const selectors = [
        '.brand',
        '.nav-links a',
        '.nav-inner .key',
        '.hero-content',
        '.hero-telemetry',
        '.cli-chip',
        'button[aria-label="Copy CLI command"]',
        '#moments .panel',
        '#quickstart .panel',
      ]
      return selectors
        .map((sel) => {
          const rect = document.querySelector(sel)?.getBoundingClientRect()
          return rect ? { sel, left: Math.round(rect.left), right: Math.round(rect.right), vw } : null
        })
        .filter((item) => item && (item.left < 12 || item.right > item.vw - 12))
    })
    assert.deepEqual(clipped, [], `Clipped or flush elements at ${vp.width}px: ${JSON.stringify(clipped)}`)
  }

  // 10. Dedicated /quickstart guide route & query persistence
  await page.setViewport({ width: 1280, height: 800 })
  await page.goto(server.resolvedUrls.local[0] + 'quickstart?runtime=python', { waitUntil: 'domcontentloaded' })
  await page.waitForSelector('main.quickstart-main')
  assert.match(await page.$eval('main.quickstart-main pre', (el) => el.innerText), /python -m venv \.venv/)
  await page.click('button[data-runtime="java"]')
  await page.waitForFunction(() => window.location.search === '?runtime=java')
  await page.reload({ waitUntil: 'domcontentloaded' })
  assert.equal(await page.$eval('button[data-runtime="java"]', (el) => el.getAttribute('aria-pressed')), 'true')
  assert.match(await page.$eval('main.quickstart-main', (el) => el.innerText), /\/api\/v1\/orders\/\{orderId\}/)

  assert.deepEqual(errors, [])
  console.log('ALL_COBALT_E2E_PASSED')
} finally {
  await browser?.close()
  await server.close()
}
