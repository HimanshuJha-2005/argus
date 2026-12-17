import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Pause, Play } from 'lucide-react'

const chapters = ['Contract', 'Response', 'Contract Drift']
const captions = [
  'The example Contract declares a 200 response.',
  'The Endpoint also returns a 500 error.',
  'Orange blocks show the undeclared 500 response.',
]
const seconds = 5
const cycle = chapters.length * seconds
const cells = Array.from({length: 121}, (_, n) => {
  const x = n % 11 - 5
  const z = Math.floor(n / 11) - 5
  return { x, z, changed: Math.abs(x - 1) <= 1 && Math.abs(z + 1) <= 1 }
})

function ease(value: number) {
  const t = Math.max(0, Math.min(1, value))
  return t * t * (3 - 2 * t)
}

// Draw each field in camera depth order. The base is the committed schema,
// the upper layer is the response, and the lifted group is the difference.
function renderer(canvas: HTMLCanvasElement) {
  const ctx = canvas.getContext('2d')!
  const styles = getComputedStyle(canvas)
  const color = (key: string) => styles.getPropertyValue('--' + key).trim()
  const grid = color('draft')
  const edge = color('paper')
  const shades = ['base', 'field', 'delta'].map(name =>
    ['top','left','right'].map(face => color(name + '-' + face)))
  const shadow = color('shade')
  const clear = color('fade')
  type Point = [number, number]
  function polygon(points: Point[], fill: string) {
    ctx.beginPath()
    for (const [x, y] of points) ctx.lineTo(x, y)
    ctx.closePath()
    ctx.fillStyle = fill
    ctx.fill()
    ctx.strokeStyle = edge
    ctx.lineWidth = 0.65
    ctx.stroke()
  }

  return (time: number, tilt: number) => {
    ctx.setTransform(canvas.width / 600, 0, 0, canvas.height / 480, 0, 0)
    ctx.clearRect(0, 0, 600, 480)
    const phase = 2 * Math.PI * time / cycle
    const angle = Math.PI / 4 + 0.27 * Math.sin(phase) + tilt
    const cos = Math.cos(angle), sin = Math.sin(angle)
    function project(x: number, z: number, height = 0): Point {
      return [300 + 33 * (x*cos - z*sin), 306 + 17 * (x*sin + z*cos) - height]
    }
    function box(x: number, z: number, bottom: number, top: number, palette: string[]) {
      const r = 0.465
      const a = project(x-r, z-r, top), b = project(x+r, z-r, top)
      const c = project(x+r, z+r, top), d = project(x-r, z+r, top)
      const foot = project(x+r, z+r, bottom)
      polygon([d,c,foot,project(x-r,z+r,bottom)], palette[1])
      polygon([b,c,foot,project(x+r,z-r,bottom)], palette[2])
      polygon([a,b,c,d], palette[0])
    }

    ctx.strokeStyle = grid
    ctx.lineWidth = 0.7
    ctx.beginPath()
    for (let i = -8.5; i <= 8.5; i++) {
      ctx.moveTo(...project(i,-10))
      ctx.lineTo(...project(i,10))
      ctx.moveTo(...project(-10,i))
      ctx.lineTo(...project(10,i))
    }
    ctx.stroke()
    ctx.save()
    ctx.translate(300,332)
    ctx.scale(1,.55)
    const ambient = ctx.createRadialGradient(0,0,60,0,0,264)
    ambient.addColorStop(0,shadow)
    ambient.addColorStop(1,clear)
    ctx.fillStyle = ambient
    ctx.fillRect(-265,-265,530,530)
    ctx.restore()

    const ordered = [...cells].sort((a,b) => (a.x-b.x)*sin + (a.z-b.z)*cos)
    const lift = ease((time-9)/2) * (1-ease((time-13)/1.6))
    const lifted: Array<{ x: number, z: number, bottom: number, top: number }> = []
    for (const {x,z,changed} of ordered) {
      const wave = Math.sin(x*.57 + z*.74 - phase*3)
      const rise = ease((time - 3.4 - (x+z)*.12)/2.4)
      const settle = ease((time - 12.5 + (x+z)*.08)/1.7)
      const spread = rise * (1-settle)
      const height = 40 + 14*wave + 12*Math.cos(x*.7-z*.5+phase*2)
      box(x,z,0,height,shades[0])
      const gap = 2 + spread * (34 + 22*wave) * (1-lift)
      const bottom = height + gap
      const thickness = 16 + spread*18
      if (changed && lift > 0) {
        const y = bottom*(1-lift) + (193 + 7*Math.sin(phase*5))*lift
        lifted.push({x,z,bottom: y,top: y + thickness})
      } else {
        box(x,z,bottom,bottom+thickness,shades[1])
      }
    }
    if (lift > 0) {
      ctx.strokeStyle = shades[2][1]
      ctx.setLineDash([4,5])
      ctx.beginPath()
      for (const x of [-.5,2.5]) for (const z of [-2.5,.5]) {
        ctx.moveTo(...project(x,z,45))
        ctx.lineTo(...project(x,z,45+lift*146))
      }
      ctx.stroke()
      ctx.setLineDash([])
      for (const {x,z,bottom,top} of lifted) {
        box(x,z,bottom,top,shades[2])
      }
    }
  }
}

export function ContractMotion({ dark }: { dark: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const time = useRef(10.75)
  const slider = useRef<HTMLInputElement>(null)
  const camera = useRef({ tilt: 0, target: 0 })
  const paint = useRef<() => void>(() => {})
  const [chapter, setChapter] = useState(2)
  const [playing, setPlaying] = useState(() => !matchMedia('(prefers-reduced-motion: reduce)').matches)

  useEffect(() => {
    const preference = matchMedia('(prefers-reduced-motion: reduce)')
    function change() { setPlaying(!preference.matches) }
    preference.addEventListener('change', change)
    return () => preference.removeEventListener('change', change)
  }, [])

  useLayoutEffect(() => {
    const element = canvas.current!
    const draw = renderer(element)
    const timeline = slider.current!
    paint.current = () => {
      draw(time.current, camera.current.tilt)
      timeline.valueAsNumber = time.current
      const elapsed = Math.floor(time.current)
      const position = Math.floor(time.current / seconds)
      const description = `${chapters[position]}, ${elapsed} second${elapsed === 1 ? '' : 's'} of ${cycle}`
      if (timeline.ariaValueText !== description) timeline.ariaValueText = description
      timeline.style.setProperty('--progress', (time.current / cycle * 100) + '%')
    }
    let frame = 0
    let previous = 0
    let visible = false
    function tick(now: number) {
      if (previous) time.current = (time.current + Math.min(now-previous, 80)/1000) % cycle
      previous = now
      const next = Math.floor(time.current / seconds)
      if (next !== chapter) setChapter(next)
      camera.current.tilt += (camera.current.target - camera.current.tilt) * .08
      paint.current()
      frame = requestAnimationFrame(tick)
    }
    function sync() {
      cancelAnimationFrame(frame)
      previous = 0
      if (visible && playing && !document.hidden) frame = requestAnimationFrame(tick)
    }
    const observer = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting
      sync()
    })
    const resize = new ResizeObserver(() => {
      const width = Math.round(element.clientWidth * Math.min(Math.max(window.devicePixelRatio, 1.5), 2))
      element.width = width
      element.height = Math.round(width * .8)
      paint.current()
    })
    resize.observe(element)
    observer.observe(element)
    document.addEventListener('visibilitychange', sync)
    paint.current()
    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      resize.disconnect()
      document.removeEventListener('visibilitychange', sync)
    }
  }, [playing, chapter, dark])

  function seek(secondsIntoCycle: number) {
    time.current = secondsIntoCycle
    setPlaying(false)
    setChapter(Math.floor(secondsIntoCycle / seconds))
    paint.current()
  }

  return <div className="film" role="group" aria-label="Contract comparison animation">
    <canvas ref={canvas} width="600" height="480" role="img"
      onPointerMove={event => {
        if (event.pointerType === 'mouse' && playing && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
          camera.current.target = (event.nativeEvent.offsetX / event.currentTarget.clientWidth - .5) * .32
        }
      }}
      onPointerLeave={() => { camera.current.target = 0 }}
      aria-label="Layers of blocks represent the Contract and response. Orange blocks lift away to show an unexpected response shape."/>
    <input ref={slider} className="timeline" type="range" min="0" max={cycle - .01} step=".01"
      aria-label="Animation position" aria-describedby="chapter-caption"
      onKeyDown={event => {
        const direction = ['ArrowRight', 'ArrowUp'].includes(event.key) ? 1 :
          ['ArrowLeft', 'ArrowDown'].includes(event.key) ? -1 : 0
        if (!direction) return
        event.preventDefault()
        seek(Math.max(0, Math.min(cycle - .01, time.current + direction)))
      }}
      onChange={event => seek(event.currentTarget.valueAsNumber)}/>
    <div className="transport">
      <button aria-label={playing ? 'Pause animation' : 'Play animation'} onClick={() => setPlaying(!playing)}>
        {playing ? <Pause size={16}/> : <Play size={16}/>}
      </button>
      {chapters.map((label,i) => <button key={label} aria-label={'Show ' + label} aria-pressed={chapter === i}
        onClick={() => seek(i * seconds + 2)}>{label}</button>)}
    </div>
    <p id="chapter-caption">{captions[chapter]}</p>
  </div>
}
