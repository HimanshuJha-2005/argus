import { useState } from 'react'
import { ArrowRight, Check, Copy, Terminal } from 'lucide-react'
import { RuntimeCanvas } from './RuntimeCanvas'
import { ApproachComparison } from './landing/ApproachComparison'
import { ArchitectureFlow } from './landing/ArchitectureFlow'
import { FaqSection } from './landing/FaqSection'
import { InteractiveShowcase } from './landing/InteractiveShowcase'

export function LandingPage() {
  const [copiedCmd, setCopiedCmd] = useState(false)
  const attachCmd = 'java -javaagent:argus-agent.jar -jar service.jar'

  const copyCmd = async () => {
    await navigator.clipboard.writeText(attachCmd)
    setCopiedCmd(true)
    setTimeout(() => setCopiedCmd(false), 1500)
  }

  return (
    <div className="min-h-screen bg-[#fafaf9] text-zinc-950">
      <header className="sticky top-0 z-30 border-b border-zinc-200/80 bg-[#fafaf9]/90 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-6">
          <div className="flex items-center gap-10">
            <a href="/" className="font-display text-lg font-bold tracking-tight text-zinc-950">
              argus
            </a>
            <nav className="hidden items-center gap-7 text-xs font-medium text-zinc-600 md:flex">
              <a href="#platform" className="transition hover:text-zinc-950">
                Platform
              </a>
              <a href="#comparison" className="transition hover:text-zinc-950">
                Why In-Process
              </a>
              <a href="#architecture" className="transition hover:text-zinc-950">
                SDK & CLI
              </a>
              <a href="#benchmarks" className="transition hover:text-zinc-950">
                Benchmarks
              </a>
              <a href="#faq" className="transition hover:text-zinc-950">
                FAQ
              </a>
            </nav>
          </div>

          <div className="flex items-center gap-4">
            <a
              href="https://github.com/HimanshuJha-2005/argus"
              target="_blank"
              rel="noreferrer"
              className="hidden text-xs font-medium text-zinc-600 hover:text-zinc-950 sm:inline"
            >
              GitHub
            </a>
            <a
              href="#architecture"
              className="inline-flex items-center gap-1.5 rounded-full bg-zinc-950 px-4 py-2 text-xs font-medium text-white transition hover:bg-zinc-800"
            >
              Get Started
              <ArrowRight className="h-3.5 w-3.5" />
            </a>
          </div>
        </div>
      </header>

      <main>
        {/* 1. Hero */}
        <section className="mx-auto max-w-6xl px-6 pb-24 pt-20 md:pt-28">
          <div className="mx-auto max-w-3xl text-center">
            <h1 className="font-display text-5xl font-bold leading-[0.98] tracking-[-0.04em] text-zinc-950 sm:text-7xl">
              See what your APIs actually ship.
            </h1>
            <p className="mx-auto mt-6 max-w-2xl text-base leading-relaxed text-zinc-600 sm:text-lg">
              An in-process runtime sentinel for Java and Python microservices. Catch exposed
              secrets, shadow endpoints, and breaking schema drift locally before code ships.
            </p>

            <div className="mt-9 flex flex-wrap items-center justify-center gap-3">
              <a
                href="#architecture"
                className="inline-flex items-center gap-2 rounded-full bg-zinc-950 px-6 py-3 text-xs font-semibold text-white transition hover:bg-zinc-800"
              >
                Attach in 60 Seconds
                <ArrowRight className="h-3.5 w-3.5" />
              </a>

              <button
                onClick={() => void copyCmd()}
                className="inline-flex items-center gap-2.5 rounded-full border border-zinc-300 bg-white px-5 py-3 font-mono text-xs text-zinc-800 transition hover:border-zinc-400"
              >
                <Terminal className="h-3.5 w-3.5 text-zinc-500" />
                <span>{attachCmd}</span>
                {copiedCmd ? (
                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                ) : (
                  <Copy className="h-3.5 w-3.5 text-zinc-400" />
                )}
              </button>
            </div>
          </div>

          <div className="mt-16">
            <RuntimeCanvas />
          </div>
        </section>

        {/* 2. 4-Subsystem Interactive Platform Showcase */}
        <InteractiveShowcase />

        {/* 3. Side-by-Side Technical Comparison */}
        <ApproachComparison />

        {/* 4. Dark Contrast Architectural Flow & Code Tabs */}
        <ArchitectureFlow />

        {/* 5. Deployment Workflows */}
        <section id="workflows" className="border-t border-zinc-200 bg-white py-28">
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <h2 className="font-display text-3xl font-bold tracking-[-0.03em] text-zinc-950 sm:text-4xl">
                Built for staging and CI gates first.
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-zinc-600">
                Adopt Argus in developer integration tests with zero CISO sign-off, then promote to
                staging verification across teams.
              </p>
            </div>

            <div className="mt-14 grid grid-cols-1 gap-x-10 gap-y-12 md:grid-cols-2">
              <div className="border-t border-zinc-950 pt-5">
                <h3 className="font-display text-lg font-semibold text-zinc-950">
                  Pull Request Contract Gate
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-600">
                  Replay integration suites with the sensor attached, compare the synthesized
                  OpenAPI 3.1 tree against committed specs, and catch undocumented 500 error shapes
                  before merge.
                </p>
              </div>

              <div className="border-t border-zinc-950 pt-5">
                <h3 className="font-display text-lg font-semibold text-zinc-950">
                  Immediate Secret Leak Containment
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-600">
                  When an endpoint accidentally serializes Stripe keys, AWS credentials, database
                  URIs, or customer PII, findings trigger immediately with values irreversibly
                  masked.
                </p>
              </div>

              <div className="border-t border-zinc-950 pt-5">
                <h3 className="font-display text-lg font-semibold text-zinc-950">
                  AI Tool Caller Observability
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-600">
                  Identifies autonomous client traffic via <code className="font-mono">x-tool-caller</code> and user-agent headers, mapping which backend routes external AI workflows exercise.
                </p>
              </div>

              <div className="border-t border-zinc-950 pt-5">
                <h3 className="font-display text-lg font-semibold text-zinc-950">
                  Cross-Runtime Wire Parity
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-600">
                  Spring Boot JVM bytecode instrumentation and Python ASGI middleware emit the exact
                  same 14-field canonical <code className="font-mono">TelemetryEvent</code> into a
                  unified Collector.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* 6. Verified Benchmarks & Engineering Transparency */}
        <section id="benchmarks" className="border-t border-zinc-200 bg-[#0b0c0e] py-28 text-zinc-100">
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <h2 className="font-display text-3xl font-bold tracking-[-0.03em] text-white sm:text-4xl">
                Measured locally. Documented honestly.
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-zinc-400">
                Real measurements from our sustained 10-minute FastAPI benchmark and Java integration
                suite—including where transport overhead still sits.
              </p>
            </div>

            <div className="mt-14 grid grid-cols-2 gap-8 border-y border-zinc-800 py-10 lg:grid-cols-4">
              <div>
                <div className="font-display text-4xl font-bold tabular-nums text-white">~45 µs</div>
                <div className="mt-2 text-xs text-zinc-400">
                  Raw ASGI request-path capture overhead
                </div>
              </div>
              <div>
                <div className="font-display text-4xl font-bold tabular-nums text-white">
                  43,803/s
                </div>
                <div className="mt-2 text-xs text-zinc-400">
                  OpenAPI 3.1 incremental schema merges
                </div>
              </div>
              <div>
                <div className="font-display text-4xl font-bold tabular-nums text-white">
                  80,477
                </div>
                <div className="mt-2 text-xs text-zinc-400">
                  Sustained 10m requests with 0 drops
                </div>
              </div>
              <div>
                <div className="font-display text-4xl font-bold tabular-nums text-white">100</div>
                <div className="mt-2 text-xs text-zinc-400">
                  Passing tests (85 Python + 15 Java)
                </div>
              </div>
            </div>

            <div className="mt-8 rounded-xl border border-zinc-800 bg-[#111216] p-6 text-xs leading-relaxed text-zinc-400">
              <span className="font-semibold text-zinc-200">Engineering transparency:</span>{' '}
              In-process capture adds &lt;0.3 ms p99 latency on the request path, while async JSON +
              base64 HTTP loopback export adds ~0.6–0.8 ms CPU/req on trivial endpoints. Full
              before-and-after profiles live in{' '}
              <code className="font-mono text-zinc-300">argus-python/docs/PYTHON_BENCHMARKS.md</code>.
            </div>
          </div>
        </section>

        {/* 7. FAQ */}
        <FaqSection />

        {/* 8. Final Closing CTA */}
        <section className="border-t border-zinc-200 bg-white py-28">
          <div className="mx-auto max-w-4xl px-6 text-center">
            <h2 className="font-display text-4xl font-bold tracking-[-0.03em] text-zinc-950 sm:text-5xl">
              Ship verified contracts without slowing requests.
            </h2>
            <p className="mx-auto mt-4 max-w-xl text-sm leading-relaxed text-zinc-600 sm:text-base">
              Clone the repository, attach the Java or Python sensor in 60 seconds, and see what
              static specs miss on your own codebase.
            </p>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <a
                href="https://github.com/HimanshuJha-2005/argus"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-2 rounded-full bg-zinc-950 px-6 py-3 text-xs font-semibold text-white transition hover:bg-zinc-800"
              >
                Star & Clone on GitHub
                <ArrowRight className="h-3.5 w-3.5" />
              </a>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-zinc-200 bg-[#fafaf9] py-16">
        <div className="mx-auto grid max-w-6xl grid-cols-2 gap-8 px-6 text-xs md:grid-cols-4">
          <div className="col-span-2 md:col-span-1">
            <div className="font-display text-base font-bold text-zinc-950">argus</div>
            <p className="mt-2 leading-relaxed text-zinc-500">
              Local-first in-process runtime security & living contract sentinel.
            </p>
          </div>

          <div>
            <div className="font-semibold text-zinc-950">Product</div>
            <ul className="mt-3 space-y-2 text-zinc-600">
              <li>
                <a href="#platform" className="hover:text-zinc-950">
                  Runtime Engines
                </a>
              </li>
              <li>
                <a href="#comparison" className="hover:text-zinc-950">
                  In-Process vs. eBPF
                </a>
              </li>
              <li>
                <a href="#workflows" className="hover:text-zinc-950">
                  CI & Staging
                </a>
              </li>
            </ul>
          </div>

          <div>
            <div className="font-semibold text-zinc-950">Runtimes</div>
            <ul className="mt-3 space-y-2 text-zinc-600">
              <li>
                <a href="#architecture" className="hover:text-zinc-950">
                  Java 21 ByteBuddy Sensor
                </a>
              </li>
              <li>
                <a href="#architecture" className="hover:text-zinc-950">
                  Python FastAPI / ASGI
                </a>
              </li>
              <li>
                <a href="#benchmarks" className="hover:text-zinc-950">
                  Local Benchmarks
                </a>
              </li>
            </ul>
          </div>

          <div>
            <div className="font-semibold text-zinc-950">Resources</div>
            <ul className="mt-3 space-y-2 text-zinc-600">
              <li>
                <a
                  href="https://github.com/HimanshuJha-2005/argus"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-zinc-950"
                >
                  GitHub Repository
                </a>
              </li>
              <li>
                <a
                  href="https://github.com/HimanshuJha-2005/argus/blob/main/GLOSSARY.md"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-zinc-950"
                >
                  Domain Glossary
                </a>
              </li>
              <li>
                <a href="#faq" className="hover:text-zinc-950">
                  Engineering FAQ
                </a>
              </li>
            </ul>
          </div>
        </div>
      </footer>
    </div>
  )
}
