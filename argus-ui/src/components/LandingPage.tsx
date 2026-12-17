import { flushSync } from 'react-dom'
import { Quickstart } from './Quickstart'
import { ConsolePreview } from './landing/ConsolePreview'
import { ContractMotion } from './landing/ContractMotion'
import { useEffect, useRef, useState } from 'react'
import { Github, Menu, Moon, Sun, X, Terminal, ChevronDown } from 'lucide-react'
import { ApproachComparison } from './landing/ApproachComparison'
import { ArchitectureFlow, type CodeTab } from './landing/ArchitectureFlow'
import { FaqSection } from './landing/FaqSection'
import { InteractiveShowcase } from './landing/InteractiveShowcase'
import { CopyButton } from './landing/CopyButton'

const github = 'https://github.com/HimanshuJha-2005/argus'
const jar = '-jar service.jar'
const java = 'java -javaagent:argus-agent.jar '
const examples = {
  java: java + jar,
  python: 'from argus_python import ArgusASGIMiddleware\napp.add_middleware(ArgusASGIMiddleware, service_name="orders-service")',
}
const sections = [
  ['platform', 'Platform'], ['comparison', 'Comparison'], ['architecture', 'Setup'],
  ['workflows', 'Workflows'], ['benchmarks', 'Benchmarks'], ['faq', 'FAQ'],
]

function SectionLinks() {
  const [current, setCurrent] = useState('')
  useEffect(() => {
    const targets = sections.map(([id]) => document.getElementById(id)!)
    function update() {
      const line = window.innerHeight * .38
      const section = targets.find(target => {
        const rect = target.getBoundingClientRect()
        return rect.top <= line && rect.bottom > line
      })
      setCurrent(section?.id ?? '')
    }
    update()
    window.addEventListener('scroll', update, { passive: true })
    window.addEventListener('resize', update)
    return () => {
      window.removeEventListener('scroll', update)
      window.removeEventListener('resize', update)
    }
  }, [])
  return sections.map(([id, name]) =>
    <a key={id} href={'#' + id} aria-current={current === id ? 'location' : undefined}>{name}</a>)
}

const workflows = [
  ['Check pull requests', 'Compare the OpenAPI 3.1 Contract from integration tests with the committed version to catch undocumented 500 responses before merge.', '+ 500  { error, code, retryable }'],
  ['Find exposed secrets', 'Inspect masked findings for Stripe keys, AWS credentials, database URIs and personal information in responses.', 'stripeKey: sk_liv****8124'],
  ['Trace Tool Callers', 'Use x-tool-caller and user-agent headers to see which Endpoints each Tool Caller exercises.', 'x-tool-caller: orders-assistant'],
  ['Java and Python', 'Spring Boot and ASGI Runtime Sensors send the same 14-field Telemetry Event to one local Collector.', 'POST http://127.0.0.1:4319/v1/telemetry'],
]
const measurements = [
  ['~45 µs', 'ASGI capture per request', 'The request path covers capture only. A background task exports the Telemetry Event separately.'],
  ['43,803/s', 'OpenAPI 3.1 schema merges', 'The schema benchmark measured 1,000 observations. This rate describes schema processing, not HTTP throughput.'],
  ['80,477', 'Requests in 10 minutes with zero drops', 'The 10-minute FastAPI run completed 80,477 workload requests with zero failures. The workload count excludes 126 warm-up and control requests.'],
  ['124', 'Python and Java tests passed', 'The verification run passed 108 Python tests and 16 Java tests across the core, Runtime Sensor and Spring Boot sample.'],
]

function WorkflowLayers({ selected }: { selected: number | null }) {
  const [x, y] = [[0,0], [-56,0], [0,28], [-28,42]][selected ?? 0]
  return <svg className="workflow-layers" viewBox="0 0 340 320" aria-hidden="true">
    <defs>
      <g id="sheet">
        <path d="M30 90 170 160 310 90V100L170 170 30 100Z" fill="currentColor"/>
        <path d="M30 90 170 20 310 90 170 160Z" fill="var(--surface)"/>
        <path d="M170 160V170" stroke="var(--paper)"/>
        {[1,2,3,4].map(i => <path key={i} stroke="var(--paper)" strokeWidth="1.5"
          d={`M${30+i*28} ${90-i*14}l140 70 M${30+i*28} ${90+i*14}l140 -70`}/>)}
      </g>
    </defs>
    <g className="lower-sheet"><use href="#sheet" y="120"/></g>
    <g className="middle-sheet"><use href="#sheet" y="72"/></g>
    <g className="upper-sheet">
      <use href="#sheet" y="24"/>
      <path className="selected-field" style={{transform: `translate(${x}px, ${y}px)`}} fill="var(--delta-left)" stroke="var(--paper)" d="M198 100l28 -14 28 14 -28 14Z"/>
    </g>
  </svg>
}

function Actions() {
  return <div className="actions">
    <a className="primary" href="#architecture">Get started</a>
    <a href={github} target="_blank" rel="noreferrer"><Github size={18}/>View on GitHub</a>
  </div>
}

export function LandingPage({ guide = false }: { guide?: boolean }) {
  const [dark, setDark] = useState(() => document.documentElement.dataset.theme === 'dark')
  function toggleTheme() {
    const theme = dark ? 'light' : 'dark'
    function applyTheme() {
      document.documentElement.dataset.theme = theme
      document.documentElement.style.colorScheme = theme
      setDark(theme === 'dark')
    }
    if (document.startViewTransition && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
      // Include the repainted canvas and the new icon in the same snapshot.
      document.startViewTransition(() => flushSync(applyTheme))
    } else {
      applyTheme()
    }
    try { localStorage.setItem('argus-theme', theme) } catch {
      // The selected palette still applies for this visit.
    }
  }

  const [workflow, setWorkflow] = useState<number | null>(null)
  const [metric, setMetric] = useState(0)
  const [open, setOpen] = useState(false)
  const [tab, selectTab] = useState<CodeTab>('java')
  const [language, setLanguage] = useState<keyof typeof examples>('java')
  function setTab(next: CodeTab) {
    if (next === 'java' || next === 'python') setLanguage(next)
    selectTab(next)
  }
  const toggle = useRef<HTMLButtonElement>(null)
  const header = useRef<HTMLElement>(null)
  useEffect(() => {
    if (!open) return
    function dismiss(event: Event) {
      if (!header.current?.contains(event.target as Node)) setOpen(false)
    }
    const wide = matchMedia('(min-width: 1001px)')
    const close = () => setOpen(false)
    document.addEventListener('pointerdown', dismiss)
    document.addEventListener('focusin', dismiss)
    wide.addEventListener('change', close)
    return () => {
      document.removeEventListener('pointerdown', dismiss)
      document.removeEventListener('focusin', dismiss)
      wide.removeEventListener('change', close)
    }
  }, [open])

  return <div className="landing">
    <a className="skip" href="#main">Skip to content</a>
    <header ref={header} onKeyDown={event => {
      if (open && event.key === 'Escape') {
        setOpen(false)
        toggle.current?.focus()
      }
    }}>
      <div className="wrap bar">
        <a href="/" className="brand">
          <svg width="34" height="34" viewBox="0 0 34 34" fill="currentColor" aria-hidden="true">
            <path d="M17 1 33 9 17 17 1 9Z M1 13 17 21 33 13V18L17 26 1 18Z M1 22 17 30 33 22V26L17 34 1 26Z"/>
          </svg>Argus
        </a>
        <button className="menu" ref={toggle} aria-controls="links" aria-expanded={open} aria-label={open ? 'Close menu' : 'Open menu'} onClick={() => setOpen(!open)}>
          {open ? <X/> : <Menu/>}
        </button>
        <nav aria-label="Main" id="links" className={open ? 'expanded' : ''} onClick={() => setOpen(false)}>
          {guide ? <><a href="/">Overview</a><a href="#install">Install</a><a href="#run">Run</a><a href="#verify">Verify</a></> : <SectionLinks/>}
        </nav>
        <div className="header-tools">
          <a className="repo" href={github} target="_blank" rel="noreferrer"><Github size={18}/>GitHub</a>
          <button className="theme-toggle" aria-label="Dark mode" aria-pressed={dark}
            title={dark ? 'Switch to light mode' : 'Switch to dark mode'} onClick={toggleTheme}>
            {dark ? <Sun size={19} aria-hidden="true"/> : <Moon size={18} aria-hidden="true"/>}
          </button>
        </div>
      </div>
    </header>
    {guide ? <Quickstart/> : <main id="main" tabIndex={-1}>
      <div className="wrap hero">
        <div className="intro">
          <h1>See what your APIs actually ship.</h1>
          <p>Find exposed secrets, Shadow Endpoints and Contract Drift in local tests.</p>
          <Actions/>
        </div>
        <ContractMotion dark={dark}/>
        <div className="command">
          <div className="languages" role="group" aria-label="Code examples">
            <button aria-label="Java example" aria-pressed={language === 'java'} onClick={() => setTab('java')}>Java</button>
            <button aria-label="Python example" aria-pressed={language === 'python'} onClick={() => setTab('python')}>Python</button>
          </div>
          <Terminal size={16} aria-hidden="true"/>
          <code>{language === 'java'
            ? <>{java}<span>{jar}</span></>
            : examples.python}</code>
          <a className="setup-link" href={`/quickstart?runtime=${language}`}>Setup guide</a>
          <CopyButton key={language} label={language === 'java' ? 'Copy Java command' : 'Copy Python snippet'} value={examples[language]}/>
        </div>
      </div>
      <InteractiveShowcase/>
      <ConsolePreview/>
      <ApproachComparison/>
      <ArchitectureFlow tab={tab} setTab={setTab}/>
      <section id="workflows">
        <div className="wrap split">
          <div>
            <h2>From staging to CI</h2>
            <WorkflowLayers selected={workflow}/>
          </div>
          <ol>{workflows.map(([title, body, example], i) =>
            <li key={title}>
              <h3><button aria-expanded={workflow === i} onClick={() => setWorkflow(workflow === i ? null : i)}>
                {title}<ChevronDown size={18} aria-hidden="true"/>
              </button></h3>
              <p>{body}</p>
              {workflow === i && <div role="status" className="workflow-example">Example <code>{example}</code></div>}
            </li>)}</ol>
        </div>
      </section>
      <section id="benchmarks" className="dark">
        <div className="wrap">
          <h2>Local benchmarks</h2>
          <p>Results from the 10-minute FastAPI benchmark and Java integration suite.</p>
          <div className="stats" role="group" aria-label="Benchmark details">{measurements.map(([value, label], i) =>
            <div key={value}><button aria-label={label} aria-description={value} aria-pressed={metric === i} onClick={() => setMetric(i)}>
              <strong>{value}</strong>{label}
            </button></div>)}</div>
          <p className="metric-detail" role="status"><span key={metric}>{measurements[metric][2]}</span></p>
          <p>In-process capture added less than 0.3 ms of p99 latency. Asynchronous JSON and base64 export over loopback used another 0.6 to 0.8 ms of CPU per request on trivial Endpoints.</p>
          <a className="text-link" href={github + '/blob/main/argus-python/docs/PYTHON_BENCHMARKS.md'}>Read the benchmark methodology</a>
        </div>
      </section>
      <FaqSection/>
      <div className="wrap close"><h2>Try Argus on your service.</h2><Actions/></div>
    </main>}
    <footer><div className="wrap">
      <strong>Argus</strong><a href="/quickstart">Quickstart</a>
      <a href="/#platform">Platform</a><a href="/#comparison">Comparison</a><a href="/#workflows">CI and staging</a>
      <a href="/#architecture">Java and Python setup</a><a href="/#benchmarks">Benchmarks</a>
      <a href="https://github.com/HimanshuJha-2005/argus">GitHub</a><a href="https://github.com/HimanshuJha-2005/argus/blob/main/GLOSSARY.md">Glossary</a><a href="/#faq">FAQ</a>
    </div></footer>
  </div>
}
