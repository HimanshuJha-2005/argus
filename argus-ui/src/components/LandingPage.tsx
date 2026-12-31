import { useEffect, useRef, useState } from 'react'
import { Quickstart } from './Quickstart'
import { AsciiField } from './landing/AsciiField'
import { CopyButton } from './landing/CopyButton'

const GITHUB_URL = 'https://github.com/HimanshuJha-2005/argus'
const PYPI_URL = 'https://pypi.org/project/runargus/'

const MAP_STEPS = [
  {
    title: '1. Runtime Sensors',
    detail: 'Capture Route Templates, query leaks, and adaptive 256 KB / 2 MB payloads in-process.',
  },
  {
    title: '2. Bounded Queue',
    detail: 'Enqueue metadata in ~45 µs; drop excess via atomics.',
  },
  {
    title: '3. Local Collector',
    detail: 'Mask secrets in memory and merge OpenAPI 3.1 schemas.',
  },
  {
    title: '4. CI Enforcement',
    detail: 'Diff live paths and errors against your committed contract.',
  },
]

const MOMENTS = [
  {
    label: 'PetClinic 400',
    file: 'spring-petclinic-rest-4.0.2.jar',
    status: 'Exit code 1 (3 shadow, 1 drift)',
    code: `$ argus gate --service petclinic --contract petclinic_openapi.json\n[ARGUS CI GATE] FAILED:\n  - 3 shadow endpoints: GET /actuator/health, GET /v3/api-docs, GET /**\n  - POST /api/owners HTTP 400: undeclared media type application/problem+json\n  - 56 PII findings masked locally (emails, phone numbers)`,
  },
  {
    label: 'FastAPI 422',
    file: 'fastapi-realworld-backend (ASGI 3.0)',
    status: 'Exit code 1 (5 drift, 1 shadow)',
    code: `$ argus gate --service conduit-fastapi --contract openapi.json\n[ARGUS CI GATE] FAILED:\n  - 5 endpoints with OpenAPI drift (undeclared 400/403/404 and custom 422 errors)\n  - 1 shadow endpoint detected: GET /_unmatched\n  - 10 secret/PII alerts masked (JWT eyJhbG****oSqo, email)`,
  },
  {
    label: 'Secret masking',
    file: 'PayloadInspector (in-memory scan)',
    status: '0 raw bytes stored',
    code: `CRITICAL  SECRET_LEAK  GET /api/v1/internal/dump  sk_liv****8124\nHIGH      SECRET_LEAK  POST /api/users/login      eyJhbG****oSqo\nMEDIUM    PII_LEAK     GET /api/owners            op***@company.dev\n\nBody cap: 256 KB L1 / 2 MB L2 (truncated bodies excluded from OpenAPI schema merge)`,
  },
  {
    label: 'Burst saturation',
    file: 'Uvicorn saturation run (128-slot buffer)',
    status: '0 host HTTP errors',
    code: `Scenario: 600 concurrent requests against intentionally tight 128-slot buffer\n  Observed:      653 requests\n  Enqueued:      179 batches\n  Atomic drops:  473 telemetry events\n  Host errors:   0 (app request threads never waited)`,
  },
]

const NODE_TO_STEP: Record<MapNodeId, number> = {
  java: 0,
  python: 0,
  buffer: 1,
  collector: 2,
  gate: 3,
}

type MapNodeId = 'java' | 'python' | 'buffer' | 'collector' | 'gate'

export function LandingPage({ guide = false }: { guide?: boolean }) {
  const [heroRuntime, setHeroRuntime] = useState<'java' | 'python'>('java')
  const [hoveredStep, setHoveredStep] = useState<number | null>(null)
  const [selectedStep, setSelectedStep] = useState<number | null>(null)
  const [momentIdx, setMomentIdx] = useState(0)
  const [qsRuntime, setQsRuntime] = useState<'java' | 'python'>('java')
  const [qsShell, setQsShell] = useState<'unix' | 'ps'>('unix')
  const [elbowsDrawn, setElbowsDrawn] = useState(false)

  const activeStep = hoveredStep ?? selectedStep
  const toggleStep = (step: number) => setSelectedStep((cur) => (cur === step ? null : step))
  const mappingRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (guide) return
    document.title = 'Argus'
  }, [guide])

  useEffect(() => {
    if (guide || !mappingRef.current) return
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) setElbowsDrawn(true)
      },
      { threshold: 0.25 },
    )
    observer.observe(mappingRef.current)
    return () => observer.disconnect()
  }, [guide])

  const heroCommand =
    heroRuntime === 'java'
      ? 'argus run --jar app.jar --contract openapi.json'
      : 'argus run --asgi app.main:app --contract openapi.json'

  const activateCmd = qsShell === 'ps' ? '.\\.venv\\Scripts\\Activate.ps1' : 'source .venv/bin/activate'
  const sep = qsShell === 'ps' ? '; ' : ' && '
  const runLine =
    qsRuntime === 'java'
      ? 'argus run --jar target/your-app.jar --service my-service'
      : 'argus run --asgi app.main:app --service my-service --port 8000'
  const serviceName = 'my-service'
  const qsCommands = `python -m venv .venv\n${activateCmd}\npip install runargus\n\n${runLine}\n\nargus status --service ${serviceName}${sep}argus gate --service ${serviceName} --contract openapi.json --min-severity HIGH`

  const activeMoment = MOMENTS[momentIdx]

  return (
    <>
      <a className="skip" href="#main">
        Skip to content
      </a>

      <header className="site-header">
        <div className="container nav-inner">
          <a href={guide ? '/' : '#top'} className="brand" aria-label="Argus home">
            <svg width="22" height="22" viewBox="0 0 34 34" fill="currentColor" aria-hidden="true">
              <path d="M17 1 33 9 17 17 1 9Z M1 13 17 21 33 13V18L17 26 1 18Z M1 22 17 30 33 22V26L17 34 1 26Z" />
            </svg>
            Argus
          </a>

          <nav className="nav-links" aria-label="Main">
            {guide ? (
              <>
                <a href="/">Overview</a>
                <a href="#install">Install</a>
                <a href="#run">Run</a>
                <a href="#verify">Verify</a>
              </>
            ) : (
              <>
                <a href="/quickstart">Quickstart</a>
                <a href="#system-map">Flow</a>
                <a href="#before-after">Mapping</a>
                <a href="#benchmarks">Benchmarks</a>
              </>
            )}
          </nav>

          <a className="key key--sm" href={GITHUB_URL} target="_blank" rel="noreferrer">
            GitHub
          </a>
        </div>
      </header>

      {guide ? (
        <Quickstart />
      ) : (
        <main id="main" tabIndex={-1}>
          <section className="hero-band" id="top">
            <AsciiField />
            <div className="container hero-grid">
              <div className="hero-content">
                <h1>See what your APIs actually ship</h1>
                <p className="lead">
                  In-process sensors catch leaked secrets, Shadow Endpoints, and OpenAPI drift locally.
                </p>
                <div className="hero-actions">
                  <a className="key key--primary" href="#quickstart">
                    Run locally
                  </a>
                  <a className="key" href="#before-after">
                    Inspect diff
                  </a>
                </div>
                <div className="cli-chip">
                  <div className="cli-runtime-tray" role="group" aria-label="Select runtime">
                    <button
                      type="button"
                      aria-pressed={heroRuntime === 'java'}
                      onClick={() => setHeroRuntime('java')}
                    >
                      Java
                    </button>
                    <button
                      type="button"
                      aria-pressed={heroRuntime === 'python'}
                      onClick={() => setHeroRuntime('python')}
                    >
                      Python
                    </button>
                  </div>
                  <code id="hero-cli">{heroCommand}</code>
                  <CopyButton label="Copy CLI command" value={heroCommand} />
                </div>
              </div>

              <div className="cut hero-telemetry" aria-label="Sample runtime observations">
                <div className="hero-telemetry-row">
                  <span className="hero-telemetry-path">GET /api/owners</span>
                  <span className="hero-status-ok">200 OK (PII masked)</span>
                </div>
                <div className="hero-telemetry-row">
                  <span className="hero-telemetry-path">POST /api/owners</span>
                  <span className="hero-status-bad">400 problem+json drift</span>
                </div>
                <div className="hero-telemetry-row">
                  <span className="hero-telemetry-path">GET /actuator/health</span>
                  <span className="hero-status-bad">Shadow endpoint</span>
                </div>
                <div className="hero-telemetry-row">
                  <span className="hero-telemetry-path">GET /api/v1/internal/dump</span>
                  <span className="hero-status-bad">sk_liv****8124 exit 1</span>
                </div>
              </div>
            </div>
          </section>

          <section className="band band--tinted" id="system-map">
            <div className="container">
              <div className="head-split">
                <h2>Inside your process, out to loopback</h2>
                <p className="lead">
                  Telemetry events enter a bounded ring buffer and never leave localhost.
                </p>
              </div>

              <div className="cut map-shell">
                <div className="map-scroll-hint" aria-hidden="true">
                  Swipe diagram to inspect full flow &rarr;
                </div>
                <div className="map-svg-wrap">
                  <svg
                    className="map-svg"
                    viewBox="0 0 1120 260"
                    role="img"
                    aria-label="Argus runtime telemetry flow from Java and Python sensors through the 16,384-slot ring buffer to the local Collector and CI gate"
                  >
                    <path className="map-edge" d="M 220 75 C 275 75, 285 130, 340 130" />
                    <path className="map-edge" d="M 220 185 C 275 185, 285 130, 340 130" />
                    <path className="map-edge" d="M 550 130 L 630 130" />
                    <path className="map-edge" d="M 840 130 L 900 130" />

                    <circle className="map-pulse" cx="280" cy="102" r="4">
                      <animate attributeName="cx" values="220;340" dur="1.8s" repeatCount="indefinite" />
                      <animate attributeName="cy" values="75;130" dur="1.8s" repeatCount="indefinite" />
                    </circle>
                    <circle className="map-pulse" cx="590" cy="130" r="4">
                      <animate attributeName="cx" values="550;630" dur="1.4s" repeatCount="indefinite" />
                    </circle>

                    <g
                      className={`map-node ${activeStep === NODE_TO_STEP.java ? 'active' : ''}`}
                      onMouseEnter={() => setHoveredStep(NODE_TO_STEP.java)}
                      onMouseLeave={() => setHoveredStep(null)}
                      onClick={() => toggleStep(NODE_TO_STEP.java)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          toggleStep(NODE_TO_STEP.java)
                        }
                      }}
                    >
                      <rect x="20" y="35" width="200" height="76" rx="8" />
                      <text className="node-title" x="36" y="65">
                        Java 21 agent
                      </text>
                      <text className="node-sub" x="36" y="88">
                        io.argus.agent.shadow.*
                      </text>
                    </g>

                    <g
                      className={`map-node ${activeStep === NODE_TO_STEP.python ? 'active' : ''}`}
                      onMouseEnter={() => setHoveredStep(NODE_TO_STEP.python)}
                      onMouseLeave={() => setHoveredStep(null)}
                      onClick={() => toggleStep(NODE_TO_STEP.python)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          toggleStep(NODE_TO_STEP.python)
                        }
                      }}
                    >
                      <rect x="20" y="145" width="200" height="76" rx="8" />
                      <text className="node-title" x="36" y="175">
                        Python ASGI
                      </text>
                      <text className="node-sub" x="36" y="198">
                        ArgusASGIMiddleware
                      </text>
                    </g>

                    <g
                      className={`map-node ${activeStep === NODE_TO_STEP.buffer ? 'active' : ''}`}
                      onMouseEnter={() => setHoveredStep(NODE_TO_STEP.buffer)}
                      onMouseLeave={() => setHoveredStep(null)}
                      onClick={() => toggleStep(NODE_TO_STEP.buffer)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          toggleStep(NODE_TO_STEP.buffer)
                        }
                      }}
                    >
                      <rect x="340" y="92" width="210" height="76" rx="8" />
                      <text className="node-title" x="356" y="122">
                        Ring Buffer
                      </text>
                      <text className="node-sub" x="356" y="145">
                        16,384 slots, 0 blocks
                      </text>
                    </g>

                    <g
                      className={`map-node ${activeStep === NODE_TO_STEP.collector ? 'active' : ''}`}
                      onMouseEnter={() => setHoveredStep(NODE_TO_STEP.collector)}
                      onMouseLeave={() => setHoveredStep(null)}
                      onClick={() => toggleStep(NODE_TO_STEP.collector)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          toggleStep(NODE_TO_STEP.collector)
                        }
                      }}
                    >
                      <rect x="630" y="92" width="210" height="76" rx="8" />
                      <text className="node-title" x="646" y="122">
                        Local Collector
                      </text>
                      <text className="node-sub" x="646" y="145">
                        localhost:4319 (masked)
                      </text>
                    </g>

                    <g
                      className={`map-node ${activeStep === NODE_TO_STEP.gate ? 'active' : ''}`}
                      onMouseEnter={() => setHoveredStep(NODE_TO_STEP.gate)}
                      onMouseLeave={() => setHoveredStep(null)}
                      onClick={() => toggleStep(NODE_TO_STEP.gate)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          toggleStep(NODE_TO_STEP.gate)
                        }
                      }}
                    >
                      <rect x="900" y="92" width="200" height="76" rx="8" />
                      <text className="node-title" x="916" y="122">
                        CI Gate
                      </text>
                      <text className="node-sub" x="916" y="145">
                        argus gate (exit 1)
                      </text>
                    </g>
                  </svg>
                </div>

                <div className="map-legend">
                  {MAP_STEPS.map((step, i) => (
                    <div
                      key={step.title}
                      className={activeStep === i ? 'active' : ''}
                      onMouseEnter={() => setHoveredStep(i)}
                      onMouseLeave={() => setHoveredStep(null)}
                      onClick={() => toggleStep(i)}
                    >
                      <strong>{step.title}</strong>
                      <span>{step.detail}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </section>

          <section className="band" id="before-after">
            <div className="container">
              <div className="head-split">
                <h2>Before and after runtime observation</h2>
                <p className="lead">
                  Static specs document controller annotations. Runtime sensors capture what exception handlers actually emit.
                </p>
              </div>

              <div ref={mappingRef} className={`cut panel ${elbowsDrawn ? 'drawn' : ''}`}>
                <div className="panel-head">
                  <span>Static OpenAPI vs. Observed Telemetry</span>
                  <strong>fastapi-realworld-backend (POST /api/users/login)</strong>
                </div>
                <div className="mapping-grid">
                  <div className="mapping-pane">
                    <div className="mapping-col-title">Static OpenAPI</div>
                    <pre className="mapping-col">{`{
  "paths": {
    "/api/users/login": {
      "post": {
        "200": { "token": "string" },
        "422": { "detail": "ValidationError[]" }
      }
    }
  }
  /* /_unmatched absent from spec */
}`}</pre>
                  </div>
                  <svg className="mapping-elbows" viewBox="0 0 88 334" preserveAspectRatio="none" aria-hidden="true">
                    <path className="elbow-line" d="M 0 141 C 36 141, 52 141, 88 141" />
                    <path className="elbow-line" d="M 0 167 C 36 167, 52 167, 88 167" />
                    <path className="elbow-line" d="M 0 271 C 36 271, 52 271, 88 271" />
                  </svg>
                  <div className="mapping-pane">
                    <div className="mapping-col-title">Observed Telemetry</div>
                    <pre className="mapping-col">{`{
  "paths": {
    "/api/users/login": {
      "post": {\n`}
                      <span className="map-row map-row--ok">{'        "200": { "token": "eyJhbG****oSqo" }'}</span>
                      <span className="map-row map-row--err">{'      + "422": { "status", "type", "errors" }'}</span>
                      {`      }
    }
  }\n`}
                      <span className="map-row map-row--err">{'  + "GET /_unmatched": Shadow endpoint (exit 1)'}</span>
                      {'}'}
                    </pre>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <section className="band band--tinted" id="moments">
            <div className="container">
              <div className="head-split">
                <h2>Four verified failure modes</h2>
                <p className="lead">
                  Tested against unmodified spring-petclinic-rest and fastapi-realworld-backend repositories.
                </p>
              </div>

              <div className="tray" role="tablist" aria-label="Verified Argus findings">
                {MOMENTS.map((item, idx) => (
                  <button
                    key={item.label}
                    id={`moment-tab-${idx}`}
                    type="button"
                    role="tab"
                    aria-selected={momentIdx === idx}
                    aria-controls={`moment-panel-${idx}`}
                    onClick={() => setMomentIdx(idx)}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <div
                id={`moment-panel-${momentIdx}`}
                className="cut panel"
                role="tabpanel"
                aria-labelledby={`moment-tab-${momentIdx}`}
              >
                <div className="panel-head">
                  <span>{activeMoment.file}</span>
                  <strong>{activeMoment.status}</strong>
                </div>
                <pre className="moment-code">{activeMoment.code}</pre>
              </div>
            </div>
          </section>

          <section className="band" id="benchmarks">
            <div className="container">
              <div className="head-split">
                <h2>Measured overhead and platforms</h2>
                <p className="lead">
                  Local Java 21 and Python 3.11+ ASGI runs.
                </p>
              </div>

              <table className="api-table">
                <thead>
                  <tr>
                    <th>Workload</th>
                    <th>Baseline</th>
                    <th>With Argus</th>
                    <th>Measured delta</th>
                    <th>Drops</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="wash">
                    <td data-label="Workload">Spring Boot 3.4.5 (-javaagent)</td>
                    <td data-label="Baseline" className="mono">14.879 ms p50</td>
                    <td data-label="With Argus" className="mono">14.366 ms p50</td>
                    <td data-label="Measured delta" className="accent-val">-0.513 ms p50 (-1.004 ms p99; loopback jitter)</td>
                    <td data-label="Drops" className="mono">0</td>
                  </tr>
                  <tr>
                    <td data-label="Workload">FastAPI ASGI capture path</td>
                    <td data-label="Baseline" className="mono">N/A</td>
                    <td data-label="With Argus" className="mono">45.569 µs</td>
                    <td data-label="Measured delta" className="accent-val">Enqueue only (async export)</td>
                    <td data-label="Drops" className="mono">0</td>
                  </tr>
                  <tr>
                    <td data-label="Workload">10-minute sustained load</td>
                    <td data-label="Baseline" className="mono">0 errors</td>
                    <td data-label="With Argus" className="mono">80,477 reqs</td>
                    <td data-label="Measured delta" className="accent-val">0 failed HTTP responses</td>
                    <td data-label="Drops" className="mono">0</td>
                  </tr>
                  <tr>
                    <td data-label="Workload">128-slot stress burst</td>
                    <td data-label="Baseline" className="mono">N/A</td>
                    <td data-label="With Argus" className="mono">600 concurrent</td>
                    <td data-label="Measured delta" className="accent-val">0 host blocks</td>
                    <td data-label="Drops" className="mono">473 atomic</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section className="band band--tinted" id="quickstart">
            <div className="container close-grid">
              <div className="close-copy">
                <h2>Run locally in two minutes</h2>
                <p>Install runargus to attach Java 21 and Python ASGI sensors locally.</p>

                <div className="close-switches">
                  <div className="tray" role="group" aria-label="Runtime">
                    <button
                      type="button"
                      aria-pressed={qsRuntime === 'java'}
                      onClick={() => setQsRuntime('java')}
                    >
                      Java 21
                    </button>
                    <button
                      type="button"
                      aria-pressed={qsRuntime === 'python'}
                      onClick={() => setQsRuntime('python')}
                    >
                      Python
                    </button>
                  </div>
                  <div className="tray" role="group" aria-label="Shell">
                    <button
                      type="button"
                      aria-pressed={qsShell === 'unix'}
                      onClick={() => setQsShell('unix')}
                    >
                      macOS / Linux
                    </button>
                    <button
                      type="button"
                      aria-pressed={qsShell === 'ps'}
                      onClick={() => setQsShell('ps')}
                    >
                      PowerShell
                    </button>
                  </div>
                </div>

                <div className="close-actions">
                  <CopyButton label="Copy Quickstart commands" text="Copy commands" value={qsCommands} primary />
                  <a className="key" href="/quickstart">
                    Open Quickstart
                  </a>
                </div>
              </div>

              <div className="cut panel close-screen">
                <div className="panel-head">
                  <span>Terminal</span>
                  <strong>175 tests passing</strong>
                </div>
                <pre className="close-pre">{qsCommands}</pre>
              </div>
            </div>
          </section>
        </main>
      )}

      <footer className="colophon">
        <div className="container colophon-inner">
          <span>Argus, Apache 2.0. Himanshu Jha, Vansh Mhatre, Koustav Naskar.</span>
          <div className="colophon-links">
            <a href="/quickstart">Quickstart</a>
            <a href={PYPI_URL} target="_blank" rel="noreferrer">
              PyPI
            </a>
            <a href={GITHUB_URL} target="_blank" rel="noreferrer">
              GitHub
            </a>
            <a href={GITHUB_URL + '/blob/main/docs/JAVA_BENCHMARKS.md'} target="_blank" rel="noreferrer">
              Java
            </a>
            <a href={GITHUB_URL + '/blob/main/argus-python/docs/PYTHON_BENCHMARKS.md'} target="_blank" rel="noreferrer">
              Python
            </a>
            <a
              href={GITHUB_URL + '/blob/main/docs/RUNTIME_VS_STATIC_EXPERIMENTS.md'}
              target="_blank"
              rel="noreferrer"
            >
              Experiments
            </a>
          </div>
        </div>
      </footer>
    </>
  )
}
