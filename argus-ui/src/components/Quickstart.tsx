import { useEffect, useState } from 'react'
import { CopyButton } from './landing/CopyButton'

function CommandBlock({ title, code, copyLabel }: { title: string; code: string; copyLabel: string }) {
  return (
    <div className="cut panel qs-step-box">
      <div className="panel-head">
        <span>{title}</span>
        <CopyButton label={copyLabel} value={code} />
      </div>
      <pre className="close-pre">{code}</pre>
    </div>
  )
}

export function Quickstart() {
  const [runtime, setRuntime] = useState<'python' | 'java'>(() =>
    new URLSearchParams(window.location.search).get('runtime') === 'java' ? 'java' : 'python',
  )
  const [shell, setShell] = useState<'unix' | 'ps'>('unix')

  const java = runtime === 'java'
  const ps = shell === 'ps'
  const port = java ? 8080 : 8000

  useEffect(() => {
    document.title = 'Argus'
  }, [])

  function switchRuntime(next: 'python' | 'java') {
    setRuntime(next)
    window.history.replaceState(null, '', '/quickstart?runtime=' + next)
  }

  const activateCmd = ps ? '.\\.venv\\Scripts\\Activate.ps1' : 'source .venv/bin/activate'
  const installCmd = `python -m venv .venv\n${activateCmd}\npython -m pip install runargus`
  const runCmd = java
    ? 'argus run --jar target/your-app.jar --service sample-java'
    : 'argus run --asgi app.main:app --service sample-py --port 8000'
  const service = java ? 'sample-java' : 'sample-py'
  const gateSep = ps ? '; ' : ' && '
  const gateCmd = `argus status --service ${service}${gateSep}argus gate --service ${service} --contract openapi.json --min-severity HIGH`

  return (
    <main id="main" className="container quickstart-main" tabIndex={-1}>
      <aside className="qs-aside">
        <a className="key key--sm" href="/">
          Back to Argus
        </a>
        <h1>Run Argus locally</h1>
        <p>Start a sample service, send one request, and inspect the OpenAPI Contract on localhost.</p>

        <div className="close-switches" style={{ marginTop: 'var(--space-lg)' }}>
          <div className="tray" role="group" aria-label="Sample runtime">
            {(['python', 'java'] as const).map((name) => (
              <button
                key={name}
                type="button"
                data-runtime={name}
                aria-pressed={runtime === name}
                onClick={() => switchRuntime(name)}
              >
                {name === 'java' ? 'Java' : 'Python'}
              </button>
            ))}
          </div>

          <div className="tray" role="group" aria-label="Shell">
            <button type="button" aria-pressed={!ps} onClick={() => setShell('unix')}>
              macOS / Linux
            </button>
            <button type="button" aria-pressed={ps} onClick={() => setShell('ps')}>
              PowerShell
            </button>
          </div>
        </div>
      </aside>

      <div className="qs-steps">
        <section className="qs-step" id="install">
          <h2>1. Prepare your environment</h2>
          <p>
            Requires Python 3.11 or newer{java ? ', plus JDK 21 for your Spring Boot fat-JAR' : ''}. Run from your own service directory, or clone the{' '}
            <a href="https://github.com/HimanshuJha-2005/argus" target="_blank" rel="noreferrer">
              Argus repository
            </a>{' '}
            if you want to try the included sample apps.
          </p>
          <CommandBlock title="Environment setup" copyLabel="Copy install commands" code={installCmd} />
        </section>

        <section className="qs-step" id="run">
          <h2>2. Launch in one command</h2>
          <p>
            The unified CLI auto-starts the local Collector on port 4319 and attaches the{' '}
            {java ? 'Java -javaagent Runtime Sensor' : 'ASGI Runtime Sensor to your FastAPI target'}.
          </p>
          <CommandBlock title="argus run" copyLabel="Copy run command" code={runCmd} />
          <p>In a second terminal, inspect live endpoints and enforce the CI gate:</p>
          <CommandBlock title="argus status and gate" copyLabel="Copy gate command" code={gateCmd} />
        </section>

        <section className="qs-step" id="verify">
          <h2>3. Verify the Contract</h2>
          <p>
            Send a request to one of your endpoints on{' '}
            <a href={`http://127.0.0.1:${port}/`} target="_blank" rel="noreferrer">
              localhost:{port}
            </a>{' '}
            and then check{' '}
            <a href="http://127.0.0.1:4319/v1/openapi.json" target="_blank" rel="noreferrer">
              the generated OpenAPI document
            </a>
            . Parameterized Route Templates will appear under <span className="mono">paths</span> like this:
          </p>
          <div className="cut panel qs-step-box">
            <pre className="close-pre">{java ? '/api/v1/orders/{orderId}' : '/api/v1/orders/{order_id}'}</pre>
          </div>
        </section>
      </div>
    </main>
  )
}
