import { useEffect, useRef, useState } from 'react'
import { Quickstart } from './Quickstart'
import { AsciiField } from './landing/AsciiField'
import { CopyButton } from './landing/CopyButton'

const GITHUB_URL = 'https://github.com/HimanshuJha-2005/argus'

const JUMP_SECTIONS = [
  { href: '#system-map', label: 'Runtime flow' },
  { href: '#before-after', label: 'Schema mapping' },
  { href: '#moments', label: 'Verified runs' },
  { href: '#benchmarks', label: 'Benchmarks' },
  { href: '#quickstart', label: 'Quickstart' },
]

const MAP_STEPS = [
  {
    title: '1. Runtime Sensors',
    detail: 'Capture Route Templates and 64 KB response bodies in-process.',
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
    code: `CRITICAL  SECRET_LEAK  GET /api/v1/internal/dump  sk_liv****8124\nHIGH      SECRET_LEAK  POST /api/users/login      eyJhbG****oSqo\nMEDIUM    PII_LEAK     GET /api/owners            op***@company.dev\n\nBody cap: 64 KB (truncated bodies excluded from OpenAPI schema merge)`,
  },
  {
    label: 'Burst saturation',
    file: 'Uvicorn saturation run (128-slot buffer)',
    status: '0 host HTTP errors',
    code: `Scenario: 600 concurrent requests against intentionally tight 128-slot buffer\n  Observed:      653 requests\n  Enqueued:      179 batches\n  Atomic drops:  473 telemetry events\n  Host errors:   0 (app request threads never waited)`,
  },
]

export function LandingPage({ guide = false }: { guide?: boolean }) {
  const [heroRuntime, setHeroRuntime] = useState<'java' | 'python'>('java')
  const [mapStep, setMapStep] = useState(0)
  const [momentIdx, setMomentIdx] = useState(0)
  const [qsRuntime, setQsRuntime] = useState<'java' | 'python'>('java')
  const [qsShell, setQsShell] = useState<'unix' | 'ps'>('unix')
  const [jumpQuery, setJumpQuery] = useState('')
  const [jumpOpen, setJumpOpen] = useState(false)
  const [elbowsDrawn, setElbowsDrawn] = useState(false)

  const jumpInputRef = useRef<HTMLInputElement>(null)
  const jumpBoxRef = useRef<HTMLDivElement>(null)
  const graphiteRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (guide) return
    document.title = 'Argus, In-Process Runtime API Security'
  }, [guide])

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === '/' && document.activeElement !== jumpInputRef.current) {
        const tag = (document.activeElement as HTMLElement | null)?.tagName
        if (tag === 'INPUT' || tag === 'TEXTAREA') return
        e.preventDefault()
        jumpInputRef.current?.focus()
      } else if (e.key === 'Escape') {
        e.preventDefault()
        setJumpOpen(false)
        jumpInputRef.current?.blur()
      }
    }
    function onDocClick(e: MouseEvent) {
      if (!jumpBoxRef.current?.contains(e.target as Node)) setJumpOpen(false)
    }
    document.addEventListener('keydown', onKeyDown)
    document.addEventListener('click', onDocClick)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      document.removeEventListener('click', onDocClick)
    }
  }, [])

  useEffect(() => {
    if (guide || !graphiteRef.current) return
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) setElbowsDrawn(true)
      },
      { threshold: 0.25 },
    )
    observer.observe(graphiteRef.current)
    return () => observer.disconnect()
  }, [guide])

  const heroCommand =
    heroRuntime === 'java'
      ? 'argus run --jar app.jar --contract openapi.json'
      : 'argus run --asgi app.main:app --contract openapi.json'

  const activateCmd = qsShell === 'ps' ? '.\\.venv\\Scripts\\Activate.ps1' : 'source .venv/bin/activate'
  const sep = qsShell === 'ps' ? '; ' : ' && '
  const mvnLine = qsRuntime === 'java' ? '\nmvn package -DskipTests' : ''
  const runLine =
    qsRuntime === 'java'
      ? 'argus run --jar argus-sample/target/argus-sample-0.1.0-SNAPSHOT.jar --service sample-java'
      : 'argus run --asgi examples.sample_fastapi:app --service sample-py --port 8000'
  const serviceName = qsRuntime === 'java' ? 'sample-java' : 'sample-py'
  const qsCommands = `python -m venv .venv\n${activateCmd}\npip install "runargus[collector]"${mvnLine}\n\n${runLine}\n\nargus status --service ${serviceName}${sep}argus gate --service ${serviceName} --min-severity HIGH`

  const filteredSections = JUMP_SECTIONS.filter((item) =>
    item.label.toLowerCase().includes(jumpQuery.trim().toLowerCase()),
  )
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

          {!guide && (
            <div className="jump-box" ref={jumpBoxRef}>
              <label className="visually-hidden" htmlFor="jump-input">
                Jump to section
              </label>
              <input
                ref={jumpInputRef}
                className="jump-input"
                id="jump-input"
                type="search"
                placeholder="Jump to a section"
                autoComplete="off"
                value={jumpQuery}
                onFocus={() => setJumpOpen(true)}
                onChange={(e) => {
                  setJumpQuery(e.target.value)
                  setJumpOpen(true)
                }}
              />
              <span className="jump-kbd" aria-hidden="true">
                /
              </span>
              {jumpOpen && (
                <div className="jump-menu">
                  {filteredSections.map((item) => (
                    <a key={item.href} href={item.href} onClick={() => setJumpOpen(false)}>
                      {item.label}
                    </a>
                  ))}
                </div>
              )}
            </div>
          )}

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
                      className={`map-node ${mapStep === 0 ? 'active' : ''}`}
                      onClick={() => setMapStep(0)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          setMapStep(0)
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
                      className={`map-node ${mapStep === 0 ? 'active' : ''}`}
                      onClick={() => setMapStep(0)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          setMapStep(0)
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
                      className={`map-node ${mapStep === 1 ? 'active' : ''}`}
                      onClick={() => setMapStep(1)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          setMapStep(1)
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
                      className={`map-node ${mapStep === 2 ? 'active' : ''}`}
                      onClick={() => setMapStep(2)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          setMapStep(2)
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
                      className={`map-node ${mapStep === 3 ? 'active' : ''}`}
                      onClick={() => setMapStep(3)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          setMapStep(3)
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
                    <div key={step.title} className={mapStep === i ? 'active' : ''}>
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

              <div ref={graphiteRef} className={`graphite ${elbowsDrawn ? 'drawn' : ''}`}>
                <div className="graphite-head">
                  <span>Static OpenAPI vs. Observed Telemetry</span>
                  <strong>fastapi-realworld-backend (POST /api/users/login)</strong>
                </div>
                <div className="mapping-grid">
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
                  <svg className="mapping-elbows" viewBox="0 0 88 260" aria-hidden="true">
                    <path className="elbow-line" d="M 0 112 C 36 112, 52 112, 88 112" />
                    <path className="elbow-line" d="M 0 138 C 36 138, 52 138, 88 138" />
                    <path className="elbow-line" d="M 0 212 C 36 212, 52 212, 88 212" />
                  </svg>
                  <pre className="mapping-col">{`{
  "paths": {
    "/api/users/login": {
      "post": {\n`}
                    <span className="map-row map-row--ok">{'        "200": { "token": "eyJhbG****oSqo" }'}</span>
                    <span className="map-row map-row--err">{'+       "422": { "status", "type", "errors" }'}</span>
                    {`      }
    }
  }\n`}
                    <span className="map-row map-row--err">{'+ "GET /_unmatched": Shadow endpoint (exit 1)'}</span>
                    {'}'}
                  </pre>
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
                    type="button"
                    role="tab"
                    aria-selected={momentIdx === idx}
                    onClick={() => setMomentIdx(idx)}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              <div className="graphite">
                <div className="graphite-head">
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
                    <td data-label="Baseline" className="mono">19.433 ms p50</td>
                    <td data-label="With Argus" className="mono">19.632 ms p50</td>
                    <td data-label="Measured delta" className="accent-val">+0.199 ms p50 (+0.994 ms p99)</td>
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
                  <a className="key key--primary" href={GITHUB_URL} target="_blank" rel="noreferrer">
                    Clone on GitHub
                  </a>
                  <CopyButton label="Copy Quickstart commands" text="Copy commands" value={qsCommands} />
                </div>
              </div>

              <div className="graphite close-screen">
                <div className="graphite-head">
                  <span>Terminal</span>
                  <strong>133 tests passing</strong>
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
