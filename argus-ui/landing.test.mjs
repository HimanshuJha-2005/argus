import assert from 'node:assert/strict'
import puppeteer from 'puppeteer-core'
import { createServer } from 'vite'

const server = await createServer({ server: { port: 0, strictPort: false } })
let browser
try {
  await server.listen()
  browser = await puppeteer.launch(process.env.CHROME_PATH
    ? { executablePath: process.env.CHROME_PATH } : { channel: 'chrome' })
  const page = await browser.newPage()
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  await page.evaluateOnNewDocument(() => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: async value => {
      if (window.denyCopy) throw Error('Denied')
      window.copied = value
    } } })
  })
  await page.emulateMediaFeatures([{name: 'prefers-color-scheme', value: 'light'}])
  await page.goto(server.resolvedUrls.local[0])
  await page.waitForSelector('h1')
  assert.doesNotMatch(await page.$eval('body', n => n.innerText), /simulation|normal traffic|secret leak/i)
  assert.equal(await page.$('.hero figure'), null)
  assert.doesNotMatch(await page.$eval('.hero', n => n.innerText), /Runtime Sensor|Collector/)
  const frame = () => page.$eval('.hero canvas', canvas => canvas.toDataURL())
  const firstFrame = await frame()
  await page.waitForFunction(first => document.querySelector('.hero canvas').toDataURL() !== first, {timeout: 3000}, firstFrame)
  await page.click('[aria-label="Pause animation"]')
  const paused = await frame()
  await new Promise(resolve => setTimeout(resolve, 200))
  assert.equal(await frame(), paused)
  const themeButton = 'button[aria-label="Dark mode"]'
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  const light = await background()
  const waitForTheme = async dark => {
    await page.waitForSelector(themeButton + '[aria-pressed="' + dark + '"]', {timeout: 2000})
    await page.waitForFunction(() => !document.documentElement.matches(':active-view-transition'), {timeout: 2000})
  }
  await page.focus(themeButton)
  await page.keyboard.press('Space')
  await page.waitForFunction(() => document.getAnimations().some(a =>
    a.effect?.pseudoElement === '::view-transition-old(root)' && a.effect.getTiming().duration > 0
  ), {timeout: 2000})
  await waitForTheme(true)
  const dark = await background()
  assert.notEqual(dark, light)
  assert.notEqual(await frame(), paused)
  assert.ok(await page.$('[aria-label="Play animation"]'))
  await page.click(themeButton)
  await waitForTheme(false)
  assert.equal(await frame(), paused)
  await page.click('[aria-label="Show Contract Drift"]')
  assert.notEqual(await frame(), paused)
  await page.focus('[aria-label="Animation position"]')
  await page.keyboard.press('Home')
  assert.equal(await page.$eval('.transport [aria-pressed=true]', el => el.innerText), 'Contract')
  assert.ok(await page.$('[aria-label="Play animation"]'))
  await page.click('[aria-label="Play animation"]')
  await page.click(themeButton)
  await waitForTheme(true)
  await page.reload()
  await page.waitForSelector(themeButton)
  assert.equal(await background(), dark)
  assert.ok(await page.$('[aria-label="Pause animation"]'))
  await page.emulateMediaFeatures([{name: 'prefers-reduced-motion', value: 'reduce'}])
  await page.waitForSelector('[aria-label="Play animation"]')
  await page.click(themeButton)
  assert.equal(await background(), light)
  assert.equal(await page.evaluate(() => document.documentElement.matches(':active-view-transition')), false)
  await page.click(themeButton)
  await page.emulateMediaFeatures([])
  await page.click('.hero [aria-label="Python example"]')
  await page.click('.hero [aria-label="Copy Python snippet"]')
  await page.waitForFunction(() => window.copied?.includes('ArgusASGIMiddleware'))
  assert.equal(await page.$eval('#architecture .switches button[aria-pressed=true]', el => el.innerText), 'Python')
  await page.click('.hero [aria-label="Java example"]')
  await page.click('.hero [aria-label="Copy Java command"]')
  await page.waitForFunction(() => window.copied?.includes('-javaagent'))
  for (const width of [320, 375, 768, 1280, 1440, 1920]) {
    await page.setViewport({ width, height: 800 })
    await page.evaluate(() => document.fonts.ready)
    assert.equal(await page.evaluate(() => document.body.scrollWidth), width)
    if (width === 375) {
      await page.click(themeButton)
      await waitForTheme(false)
      assert.equal(await background(), light)
      await page.click(themeButton)
      await waitForTheme(true)
      await page.focus('button[aria-label="Open menu"]')
      await page.keyboard.press('Enter')
      await page.keyboard.press('Escape')
      assert.equal(await page.$eval('nav', n => n.getBoundingClientRect().height), 0)
      await page.click('button[aria-label="Open menu"]')
      await page.click('nav a[href="#platform"]')
      assert.equal(await page.$eval('nav', n => n.getBoundingClientRect().height), 0)
      await page.locator('::-p-aria(Network[role="button"])').setTimeout(2500).click()
      assert.equal(await page.$eval('th.chosen', n => n.innerText), 'Network capture')
    }
    if (width === 1280) {
      await page.evaluate(() => window.scrollTo(0, 0))
      assert.ok(await page.$eval('.hero .command', n => n.getBoundingClientRect().bottom <= 800))
    }
  }
  // Compare two points in the same viewport, independent of animation duration.
  const scrollSample = (selector, viewportFraction, pseudo = null) =>
    page.evaluate(async (selector, fraction, pseudo) => {
      const element = document.querySelector(selector)
      window.scrollBy(0, element.getBoundingClientRect().top - innerHeight * fraction)
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))
      return getComputedStyle(element, pseudo).transform
    }, selector, viewportFraction, pseudo)
  for (const width of [1280, 375]) {
    await page.setViewport({width, height: 800})
    for (const [target, pseudo] of [['.flow li:nth-child(2)', '::before'], ['#workflows svg > g:last-child', null]]) {
      const start = await scrollSample(target, .92, pseudo)
      await scrollSample(target, .32, pseudo)
      await page.waitForFunction((selector, pseudo, initial) =>
        getComputedStyle(document.querySelector(selector), pseudo).transform !== initial,
        {timeout: 3000}, target, pseudo, start)
    }
    await page.emulateMediaFeatures([{name: 'prefers-reduced-motion', value: 'reduce'}])
    const still = await scrollSample('#workflows svg > g:last-child', .9)
    assert.equal(await scrollSample('#workflows svg > g:last-child', .32), still)
    assert.equal(await page.$$eval('main > section', sections =>
      sections.flatMap(section => section.getAnimations({subtree: true})).length), 0)
    await page.emulateMediaFeatures([])
  }
  const click = async label => page.locator('::-p-aria(' + label + '[role="button"])').setTimeout(2500).click()
  await click('Inspect email address')
  assert.match(await page.$eval('#platform mark', el => el.innerText), /opsEmail/)
  assert.match(await page.$eval('#platform [role=status]', el => el.innerText), /domain/)
  await click('Ring Buffer')
  assert.equal(await page.$('#platform input[type=range]'), null)
  assert.match(await page.$eval('#platform', el => el.innerText), /16,384/)
  await click('Ring Buffer stage')
  assert.match(await page.$eval('#architecture [role=status]', el => el.innerText), /16,384/)
  await click('Python')
  await click('Copy snippet')
  await page.waitForFunction(() => window.copied?.includes('ArgusASGIMiddleware'))
  await page.evaluate(() => { window.denyCopy = true })
  await click('Copy Collector command')
  await page.waitForFunction(() => document.body.innerText.includes('Copy failed'))
  await click('Find exposed secrets')
  assert.match(await page.$eval('#workflows [role=status]', el => el.innerText), /sk_liv/)
  await click('OpenAPI 3.1 schema merges')
  assert.match(await page.$eval('#benchmarks [role=status]', el => el.innerText), /1,000/)
  await page.waitForSelector('nav a[href="#benchmarks"][aria-current="location"]', {timeout: 2000})
  assert.equal(await page.$eval('header', el => el.getBoundingClientRect().top), 0)
  await Promise.all([page.waitForNavigation(), page.click('header .brand')])
  await page.waitForSelector('h1')
  assert.equal(await page.$eval('h1', el => el.innerText), 'See what your APIs actually ship.')
  assert.deepEqual(errors, [])
} finally {
  await Promise.all([browser?.close(), server.close()])
}
