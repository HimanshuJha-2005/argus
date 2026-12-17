import { useState } from 'react'

type Approach = 'argus' | 'swagger' | 'ebpf'

const DETAILS: Record<
  Approach,
  {
    name: string
    routeOutput: string
    untypedOutput: string
    errorOutput: string
    privacyNote: string
    verdict: string
  }
> = {
  argus: {
    name: 'Argus Runtime Sensor',
    routeOutput: 'GET /api/v1/orders/{order_id}  (Read from framework HandlerMapping)',
    untypedOutput: 'Full object inferred: { orderId: string, price: number, item: string }',
    errorOutput: 'Captures live 404 & 500 @ControllerAdvice JSON bodies automatically',
    privacyNote: 'Local inspection and masked findings',
    verdict: 'Inspect runtime values on a laptop or CI runner',
  },
  swagger: {
    name: 'Static annotations',
    routeOutput: 'GET /api/v1/orders/{orderId}  (From static @GetMapping annotation)',
    untypedOutput: 'ResponseEntity<?> or Map<String, Object> emits empty { type: "object" }',
    errorOutput: 'Misses undeclared runtime 4xx/5xx exception handler JSON shapes',
    privacyNote: 'Never inspects runtime values, so leaked API keys pass unnoticed',
    verdict: 'Blind to dynamic payloads, leaked secrets, and live drift',
  },
  ebpf: {
    name: 'Network capture',
    routeOutput: 'GET /api/v1/orders/ord_998124  (Guesses parameters with regex heuristics)',
    untypedOutput: 'Encrypted payloads require access to decrypted traffic',
    errorOutput: 'Lacks Spring SecurityContext principal IDs and app-layer context',
    privacyNote: 'Depends on where mirrored traffic is processed',
    verdict: 'Deployment requirements vary by probe or proxy',
  },
}

const labels = { argus: 'Argus', swagger: 'Static', ebpf: 'Network' }
const rows = [
  ['routeOutput', 'Route Template'],
  ['untypedOutput', 'Dynamic payloads'],
  ['errorOutput', 'Error handling'],
  ['privacyNote', 'Privacy'],
] as const

export function ApproachComparison() {
  const [selected, setSelected] = useState<Approach>('argus')
  const keys = Object.keys(DETAILS) as Approach[]
  return <section id="comparison"><div className="wrap">
    <h2>What each approach sees</h2>
    <div className="choices">{keys.map(key =>
      <button key={key} aria-pressed={selected === key} onClick={() => setSelected(key)}>{labels[key]}</button>)}</div>
    <p aria-live="polite">{DETAILS[selected].verdict}</p>
    <table>
      <thead><tr><th>Observation</th>{keys.map(key => <th key={key} scope="col" className={key === selected ? 'chosen' : ''}>
        <button aria-pressed={key === selected} onClick={() => setSelected(key)}>{DETAILS[key].name}</button>
        <span>{DETAILS[key].name}</span>
      </th>)}</tr></thead>
      <tbody>{rows.map(([field, label]) => <tr key={field}><th scope="row">{label}</th>
        {keys.map(key => <td key={key} className={key === selected ? 'chosen' : ''}>{DETAILS[key][field]}</td>)}
      </tr>)}</tbody>
    </table>
  </div></section>
}
