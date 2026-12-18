import { useState } from 'react'
import { CopyButton } from './CopyButton'

const runs = [
  {
    label: 'Spring Boot',
    summary: 'Attached -javaagent to unmodified spring-petclinic-rest (v4.0.2) and checked against /petclinic/v3/api-docs.',
    caption: 'Caught undeclared RFC 7807 application/problem+json on 400 and 2 unlisted routes with 0 dropped events.',
    command: 'argus gate --service petclinic --contract openapi.json --min-severity HIGH',
    output: `$ argus status --service petclinic
ARGUS · Status (http://127.0.0.1:4319 · service=petclinic)
  Endpoints: 6   Shadow: 0   Alerts: 34   Dropped: 0   p50: 66.99ms   steady_p99: 112.669ms

  ENDPOINT                           STATUS              p50      p99  FLAGS
  ----------------------------------------------------------------------------
  GET /v3/api-docs                   200            112.669ms 5988.658ms  LEAK(4)
  GET /api/owners                    200            44.991ms 1599.728ms  LEAK(27)
  POST /api/owners                   400            376.301ms 376.301ms  OK

$ argus gate --service petclinic --contract openapi.json --min-severity HIGH
[ARGUS CI GATE] FAILED:
  - 2 undocumented shadow endpoint(s) detected
  - 1 endpoint(s) with OpenAPI contract drift
  -   POST /api/owners: requestBody: missing required property 'address'; HTTP 400: undeclared media type 'application/problem+json'
  (suppressed 34 alert(s) by policy)`,
  },
  {
    label: 'FastAPI',
    summary: 'Wrapped unmodified fastapi-realworld-backend (7 routers) with ArgusASGIMiddleware against /openapi.json.',
    caption: 'Caught custom 422 validation envelope fields missed by FastAPI auto-generated schema while suppressing expected login JWTs.',
    command: 'argus gate --service conduit-fastapi --contract openapi.json --policy policy.json',
    output: `$ argus status --service conduit-fastapi
ARGUS · Status (http://127.0.0.1:4319 · service=conduit-fastapi)
  Endpoints: 6   Shadow: 0   Alerts: 8   Dropped: 0   p50: 56.265ms   steady_p99: 5.684ms

$ argus gate --service conduit-fastapi --contract openapi.json --policy policy.json
[ARGUS CI GATE] FAILED:
  - 1 undocumented shadow endpoint(s) detected
  - 1 endpoint(s) with OpenAPI contract drift
  -   POST /api/articles: requestBody: missing required property 'article.title'; HTTP 422: undocumented property 'errors'
  (suppressed 8 alert(s) by policy)`,
  },
]

export function ConsolePreview() {
  const [selected, select] = useState(0)
  const run = runs[selected]
  return <section id="console">
    <div className="wrap split">
      <div>
        <h2>Verified CLI Output</h2>
        <p>{run.summary}</p>
        <div className="languages" role="group" aria-label="Verified OSS runs">
          {runs.map((item, i) => <button key={item.label} aria-pressed={i === selected}
            onClick={() => select(i)}>{item.label}</button>)}
        </div>
      </div>
      <figure>
        <div className="workbench dark cli-panel">
          <div className="cli-head">
            <code>{run.command}</code>
            <CopyButton label="Copy CLI command" value={run.command}/>
          </div>
          <pre><code>{run.output}</code></pre>
        </div>
        <figcaption>
          {run.caption}{' '}
          <a className="text-link" href="https://github.com/HimanshuJha-2005/argus/blob/main/docs/RUNTIME_VS_STATIC_EXPERIMENTS.md" target="_blank" rel="noreferrer">
            Read full experiment report
          </a>
        </figcaption>
      </figure>
    </div>
  </section>
}
