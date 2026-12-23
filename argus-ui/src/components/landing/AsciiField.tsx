import { useEffect, useRef } from 'react'

const GLYPH_CHARS = ['.', ':', '-', '=', '+', '*', '#', '%', '@']
const TELEMETRY_LABELS = [
  { row: 0.22, text: 'GET /api/owners 200' },
  { row: 0.42, text: 'POST /api/owners 400' },
  { row: 0.62, text: 'GET /actuator/health' },
  { row: 0.8, text: 'sk_liv****8124' },
]

/**
 * Generates the Cobalt 8x16 ASCII telemetry field behind the hero banner.
 * Pauses offscreen and renders a single composed still under reduced motion.
 */
export function AsciiField() {
  const canvasRef = useRef<HTMLCanvasElement>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const mq = window.matchMedia('(prefers-reduced-motion: reduce)')
    let reduced = mq.matches
    const cs = getComputedStyle(document.documentElement)
    const glyphColors = [
      cs.getPropertyValue('--color-glyph-1').trim(),
      cs.getPropertyValue('--color-glyph-2').trim(),
      cs.getPropertyValue('--color-glyph-3').trim(),
      cs.getPropertyValue('--color-glyph-4').trim(),
      cs.getPropertyValue('--color-accent-deep').trim(),
    ]

    let width = 0
    let height = 0
    let visible = true
    let pointerX = -999
    let pointerY = -999
    let lastDraw = 0
    let raf = 0

    function resize() {
      if (!canvas || !ctx) return
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      width = canvas.clientWidth
      height = canvas.clientHeight
      canvas.width = width * dpr
      canvas.height = height * dpr
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }

    resize()
    window.addEventListener('resize', resize)

    const onMotionChange = (e: MediaQueryListEvent) => {
      reduced = e.matches
      cancelAnimationFrame(raf)
      raf = requestAnimationFrame(render)
    }
    mq.addEventListener('change', onMotionChange)

    const onMove = (e: PointerEvent) => {
      pointerX = e.offsetX
      pointerY = e.offsetY
    }
    const onLeave = () => {
      pointerX = -999
      pointerY = -999
    }
    canvas.addEventListener('pointermove', onMove)
    canvas.addEventListener('pointerleave', onLeave)

    const observer = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting
    })
    observer.observe(canvas)

    function render(ts: number) {
      if (!reduced) raf = requestAnimationFrame(render)
      if (!ctx || !visible || (!reduced && ts - lastDraw < 33)) return
      lastDraw = ts

      const t = reduced ? 2.4 : ts * 0.001
      ctx.clearRect(0, 0, width, height)

      const cellW = 8
      const cellH = 16
      const cols = Math.floor(width / cellW)
      const rows = Math.floor(height / cellH)
      ctx.font = '400 12px "JetBrains Mono", monospace'
      ctx.textBaseline = 'top'

      for (let r = 0; r < rows; r++) {
        const ny = r / rows
        for (let c = 0; c < cols; c++) {
          const nx = c / cols
          if (nx < 0.36 && ny > 0.12 && ny < 0.88) continue

          const x = c * cellW
          const y = r * cellH
          const dist = pointerX > 0 ? Math.hypot(x - pointerX, y - pointerY) : 999
          const lens = dist < 110 ? (1 - dist / 110) * 0.45 : 0

          const wave =
            Math.sin(nx * 6.5 - t * 1.1 + ny * 3.0) * 0.45 +
            Math.cos(ny * 8.0 + t * 0.7) * 0.3 +
            0.25 +
            lens
          if (wave < 0.18) continue

          const charIdx = Math.min(GLYPH_CHARS.length - 1, Math.floor(wave * GLYPH_CHARS.length))
          const colorIdx = Math.min(glyphColors.length - 1, Math.floor(wave * glyphColors.length))
          ctx.fillStyle = glyphColors[colorIdx]
          ctx.fillText(GLYPH_CHARS[charIdx], x, y)
        }
      }

      ctx.font = '500 12px "JetBrains Mono", monospace'
      TELEMETRY_LABELS.forEach((item, i) => {
        const rx = width * 0.54 + ((t * 14 + i * 70) % (width * 0.12))
        const ry = height * item.row
        ctx.fillStyle = i === 0 ? glyphColors[3] : glyphColors[4]
        ctx.fillText(item.text, rx, ry)
      })
    }

    raf = requestAnimationFrame(render)
    return () => {
      cancelAnimationFrame(raf)
      observer.disconnect()
      mq.removeEventListener('change', onMotionChange)
      window.removeEventListener('resize', resize)
      canvas.removeEventListener('pointermove', onMove)
      canvas.removeEventListener('pointerleave', onLeave)
    }
  }, [])

  return <canvas ref={canvasRef} className="hero-field" aria-hidden="true" />
}
