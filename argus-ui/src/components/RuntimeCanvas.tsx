import { useEffect, useRef, useState } from 'react'

type SignalMode = 'normal' | 'leak' | 'drift'

interface Particle {
  x: number
  lane: number
  speed: number
  kind: SignalMode
  label: string
  flagged: boolean
  alpha: number
}

const ROUTES: Record<SignalMode, { path: string; badge: string; detail: string }> = {
  normal: {
    path: 'GET /api/v1/orders/{order_id}',
    badge: '200 VERIFIED · 0.18ms',
    detail: 'Route template resolved inside process · Contract synced',
  },
  leak: {
    path: 'GET /api/v1/internal/dump',
    badge: 'CRITICAL SECRET MASKED · sk_liv****8124',
    detail: 'Unmasked Stripe secret caught in-memory before response flush',
  },
  drift: {
    path: 'GET /api/v1/items/{id}',
    badge: '500 SCHEMA DRIFT',
    detail: 'Undeclared error envelope {error, code, retryable} captured',
  },
}

export function RuntimeCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const modeRef = useRef<SignalMode>('leak')
  const [mode, setMode] = useState<SignalMode>('leak')

  useEffect(() => {
    modeRef.current = mode
  }, [mode])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let animId = 0
    let frame = 0
    const particles: Particle[] = []

    const lanes = [0.28, 0.5, 0.72]

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      const rect = canvas.getBoundingClientRect()
      canvas.width = Math.max(1, Math.floor(rect.width * dpr))
      canvas.height = Math.max(1, Math.floor(rect.height * dpr))
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }

    resize()
    window.addEventListener('resize', resize)

    const spawn = () => {
      const current = modeRef.current
      const lane = Math.floor(Math.random() * lanes.length)
      const roll = Math.random()
      let kind: SignalMode = 'normal'
      if (current === 'leak' && roll < 0.45) kind = 'leak'
      else if (current === 'drift' && roll < 0.45) kind = 'drift'

      particles.push({
        x: -20,
        lane,
        speed: reducedMotion ? 0 : 2.1 + Math.random() * 1.1,
        kind,
        label: kind === 'leak' ? 'sk_live_***' : kind === 'drift' ? '500 JSON' : '200 OK',
        flagged: false,
        alpha: 1,
      })
    }

    for (let i = 0; i < 6; i++) {
      particles.push({
        x: 60 + i * 140,
        lane: i % 3,
        speed: reducedMotion ? 0 : 2.4,
        kind: i === 2 ? 'leak' : i === 4 ? 'drift' : 'normal',
        label: i === 2 ? 'sk_live_***' : i === 4 ? '500 JSON' : '200 OK',
        flagged: 60 + i * 140 > 380,
        alpha: 1,
      })
    }

    const draw = () => {
      const width = canvas.clientWidth
      const height = canvas.clientHeight
      const sensorX = width * 0.5

      ctx.clearRect(0, 0, width, height)

      // Subtle architectural grid dots
      ctx.fillStyle = 'rgba(255,255,255,0.06)'
      for (let gx = 24; gx < width; gx += 32) {
        for (let gy = 24; gy < height; gy += 32) {
          ctx.fillRect(gx, gy, 1, 1)
        }
      }

      // Horizontal stream tracks
      lanes.forEach((ratio) => {
        const y = height * ratio
        ctx.strokeStyle = 'rgba(255,255,255,0.09)'
        ctx.lineWidth = 1
        ctx.beginPath()
        ctx.moveTo(0, y)
        ctx.lineTo(width, y)
        ctx.stroke()
      })

      // In-process Sensor aperture line
      const grad = ctx.createLinearGradient(sensorX, 0, sensorX, height)
      grad.addColorStop(0, 'rgba(255,255,255,0)')
      grad.addColorStop(0.5, 'rgba(255,255,255,0.35)')
      grad.addColorStop(1, 'rgba(255,255,255,0)')
      ctx.strokeStyle = grad
      ctx.lineWidth = 1.5
      ctx.beginPath()
      ctx.moveTo(sensorX, 18)
      ctx.lineTo(sensorX, height - 18)
      ctx.stroke()

      ctx.fillStyle = '#0b0c0e'
      ctx.strokeStyle = 'rgba(255,255,255,0.22)'
      ctx.lineWidth = 1
      ctx.beginPath()
      ctx.roundRect(sensorX - 78, 16, 156, 26, 13)
      ctx.fill()
      ctx.stroke()

      ctx.fillStyle = '#e4e4e7'
      ctx.font = '500 10px "JetBrains Mono", monospace'
      ctx.textAlign = 'center'
      ctx.fillText('IN-PROCESS SENSOR', sensorX, 33)

      frame++
      if (!reducedMotion && frame % 34 === 0 && particles.length < 18) {
        spawn()
      }

      for (let i = particles.length - 1; i >= 0; i--) {
        const p = particles[i]
        p.x += p.speed
        const y = height * lanes[p.lane]

        if (p.x >= sensorX && !p.flagged) {
          p.flagged = true
        }

        const isLeak = p.kind === 'leak' && p.flagged
        const isDrift = p.kind === 'drift' && p.flagged
        const color = isLeak
          ? '#fb7185'
          : isDrift
            ? '#fbbf24'
            : p.flagged
              ? '#34d399'
              : '#a1a1aa'

        // Packet pulse
        ctx.fillStyle = color
        ctx.beginPath()
        ctx.arc(p.x, y, p.flagged && p.kind !== 'normal' ? 4.5 : 3.2, 0, Math.PI * 2)
        ctx.fill()

        if (p.flagged && p.kind !== 'normal') {
          ctx.strokeStyle = isLeak ? 'rgba(251,113,133,0.35)' : 'rgba(251,191,36,0.35)'
          ctx.lineWidth = 1
          ctx.beginPath()
          ctx.arc(p.x, y, 10, 0, Math.PI * 2)
          ctx.stroke()
        }

        ctx.fillStyle = isLeak || isDrift ? color : 'rgba(228,228,231,0.55)'
        ctx.font = '400 10px "JetBrains Mono", monospace'
        ctx.textAlign = 'left'
        ctx.fillText(p.label, p.x + 12, y + 3)

        if (p.x > width + 80) {
          particles.splice(i, 1)
        }
      }

      if (!reducedMotion) {
        animId = window.requestAnimationFrame(draw)
      }
    }

    draw()

    return () => {
      window.removeEventListener('resize', resize)
      if (animId) window.cancelAnimationFrame(animId)
    }
  }, [])

  const info = ROUTES[mode]

  return (
    <div className="overflow-hidden rounded-2xl border border-zinc-200 bg-[#0b0c0e] text-zinc-100 shadow-2xl shadow-zinc-950/10">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 px-5 py-3.5">
        <div className="flex items-center gap-3">
          <span
            className={`h-2 w-2 rounded-full ${
              mode === 'leak'
                ? 'bg-rose-400'
                : mode === 'drift'
                  ? 'bg-amber-400'
                  : 'bg-emerald-400'
            }`}
          />
          <span className="font-mono text-xs text-zinc-200">{info.path}</span>
        </div>

        <div className="flex items-center gap-1 rounded-full bg-zinc-900 p-1 text-[11px]">
          {(
            [
              ['normal', 'Normal Traffic'],
              ['leak', 'Simulate Leak'],
              ['drift', 'Simulate Drift'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => setMode(key)}
              className={`rounded-full px-3 py-1 font-medium transition ${
                mode === key ? 'bg-zinc-100 text-zinc-950' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="relative h-64 w-full sm:h-72">
        <canvas ref={canvasRef} className="block h-full w-full" />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/80 px-5 py-3 text-xs">
        <span className="text-zinc-400">{info.detail}</span>
        <span
          className={`font-mono text-[11px] font-medium ${
            mode === 'leak'
              ? 'text-rose-400'
              : mode === 'drift'
                ? 'text-amber-400'
                : 'text-emerald-400'
          }`}
        >
          {info.badge}
        </span>
      </div>
    </div>
  )
}
