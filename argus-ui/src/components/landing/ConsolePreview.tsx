import { useState } from 'react'
import { Maximize2 } from 'lucide-react'

const captures = [
  { label: 'Topology', file: '/console-topology.webp', height: 880,
    alt: 'The orders-assistant Tool Caller reaches the FastAPI service. The graph links the service to three Endpoints and highlights the internal dump in red.' },
  { label: 'Masked findings', file: '/console-findings.webp', height: 490,
    alt: 'The Collector flags a sample email address and a dummy Stripe key on GET /api/v1/internal/dump. Both values are masked.' },
]

export function ConsolePreview() {
  const [selected, select] = useState(0)
  const capture = captures[selected]
  return <section id="console">
    <div className="wrap split">
      <div>
        <h2>Runtime Console</h2>
        <p>Six local requests reached three Endpoints in the FastAPI sample. Follow the red branch to see which response exposed two sensitive fields.</p>
        <div className="languages" role="group" aria-label="Console screenshots">
          {captures.map((item, i) => <button key={item.label} aria-pressed={i === selected}
            onClick={() => select(i)}>{item.label}</button>)}
        </div>
      </div>
      <figure>
        <a href={capture.file} target="_blank" rel="noreferrer">
          <img src={capture.file} width="1280" height={capture.height} alt={capture.alt} loading="lazy"/>
          <span><Maximize2 size={16}/>Open full size</span>
        </a>
        <figcaption>Archived Runtime Console showing a local sample run. Open either screenshot to inspect the details.</figcaption>
      </figure>
    </div>
  </section>
}
