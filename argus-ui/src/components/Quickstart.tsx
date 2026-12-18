import { useEffect, useState } from 'react'
import { CopyButton } from './landing/CopyButton'

function Command({ label, code }: { label: string, code: string }) {
  return <div className="guide-command dark">
    <pre><code>{code}</code></pre>
    <CopyButton label={'Copy ' + label} value={code}/>
  </div>
}

export function Quickstart() {
  const [runtime, setRuntime] = useState(() =>
    new URLSearchParams(location.search).get('runtime') === 'java' ? 'java' : 'python')
  const java = runtime === 'java'
  const port = java ? 8080 : 8000
  useEffect(() => {
    document.title = 'Quickstart | Argus'
  }, [])

  return <main id="main" className="quickstart wrap" tabIndex={-1}>
    <div className="guide-intro">
      <a className="text-link" href="/">Back to Argus</a>
      <h1>Run Argus locally</h1>
      <p>Start a sample service, send one request and inspect the OpenAPI Contract on your machine.</p>
      <div className="languages" role="group" aria-label="Sample runtime">
        {['python', 'java'].map(name => <button key={name} data-runtime={name}
          aria-pressed={runtime === name} onClick={() => {
            setRuntime(name)
            history.replaceState(null, '', '/quickstart?runtime=' + name)
          }}>{name === 'java' ? 'Java' : 'Python'}</button>)}
      </div>
    </div>
    <div className="steps">
      <section id="install">
        <h2>1. Prepare your environment</h2>
        <p>Use Python 3.11 or newer for the Collector.{java && ' For the Spring Boot sample, install JDK 21 or 22 and Maven 3.9.'} Start in the root of your <a href="https://github.com/HimanshuJha-2005/argus">Argus checkout</a>.</p>
        <Command label="environment command" code="python -m venv .venv"/>
        <p>Activate the environment in each terminal. On Windows use <code>.&#92;.venv&#92;Scripts&#92;Activate.ps1</code> in PowerShell. On macOS or Linux use <code>source .venv/bin/activate</code>.</p>
        <Command label="install command" code={'python -m pip install -e "./argus-python[collector]"'}/>
        {java && <Command label="build command" code="mvn package -DskipTests"/>}
      </section>
      <section id="run">
        <h2>2. Launch in one command (Argus CLI)</h2>
        <p>Installing <code>argus-python</code> registers the <code>argus</code> CLI, which auto-starts the local Collector on <code>127.0.0.1:4319</code> and instruments your service{!java && ' (run from the argus-python directory)'}.</p>
        <Command label="cli run command" code={java
          ? 'argus run --jar argus-sample/target/argus-sample-0.1.0-SNAPSHOT.jar --service sample-java'
          : 'argus run --asgi examples.sample_fastapi:app --service sample-py --port 8000'}/>
        <p>In a second terminal, inspect live endpoints or enforce the CI leak &amp; drift gate:</p>
        <Command label="cli gate command" code={java
          ? 'argus status --service sample-java && argus gate --service sample-java --min-severity HIGH'
          : 'argus status --service sample-py && argus gate --service sample-py --min-severity HIGH'}/>
      </section>
      <section>
        <h2>3. Or attach manually (Collector + {java ? 'Spring Boot' : 'FastAPI'})</h2>
        <p>If your CI pipeline runs the Collector separately, start <code>argus collector</code> in terminal 1 (<a href="http://127.0.0.1:4319/health" target="_blank" rel="noreferrer">health check</a>) and launch your service in terminal 2:</p>
        <Command label="Collector command" code="argus collector --host 127.0.0.1 --port 4319"/>
        <Command label="service command" code={java
          ? 'java -javaagent:argus-agent/target/argus-agent-0.1.0-SNAPSHOT.jar -jar argus-sample/target/argus-sample-0.1.0-SNAPSHOT.jar --server.address=127.0.0.1 --server.port=8080'
          : 'python -m uvicorn examples.sample_fastapi:app --app-dir argus-python --host 127.0.0.1 --port 8000'}/>
      </section>
      <section id="verify">
        <h2>4. Verify the Contract</h2>
        <p>Open <a href={`http://127.0.0.1:${port}/api/v1/orders/42`} target="_blank" rel="noreferrer">the sample order</a>. After a moment, open <a href="http://127.0.0.1:4319/v1/openapi.json" target="_blank" rel="noreferrer">the generated OpenAPI document</a>. Under <code>paths</code>, look for this Route Template.</p>
        <pre>{java ? '/api/v1/orders/{orderId}' : '/api/v1/orders/{order_id}'}</pre>
        <p>If the path is missing, check the Collector terminal for a successful <code>POST /v1/telemetry</code> and refresh. Press <kbd>Ctrl+C</kbd> in each terminal to stop the services.</p>
        <a className="text-link" href="/#architecture">Attach Argus to your own service</a>
      </section>
    </div>
  </main>
}
