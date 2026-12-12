import { useState } from 'react'
import { Plus } from 'lucide-react'

const FAQS = [
  {
    q: 'Does attaching Argus slow down production or staging requests?',
    a: 'No. Host threads write into a pre-allocated 16,384-slot bounded ring buffer and return immediately (~45 µs capture path in ASGI benchmarks). If buffers saturate under extreme load, telemetry events drop via atomic counters—your API thread is never blocked.',
  },
  {
    q: 'Do request bodies or API keys ever leave our machine?',
    a: 'Never. Both Java and Python sensors enforce local loopback communication (127.0.0.1:4319) by default and explicitly ignore HTTP_PROXY / HTTPS_PROXY variables. Matched secrets are masked in memory before storage, and PrivacyPolicy.minimal() strips bodies completely.',
  },
  {
    q: 'Why run an in-process sensor instead of eBPF or swagger-openapi?',
    a: 'Swagger/springdoc only parses annotations, so it outputs empty schemas for Map<String, Object> responses and ignores runtime exception handlers. External eBPF probes only see literal URIs like /orders/9821 without framework context. Argus runs inside the runtime to capture both.',
  },
  {
    q: 'What if the local Collector process goes down?',
    a: 'The exporter trips an automatic half-open circuit breaker after consecutive connection failures, entering bypass cooldown without throwing exceptions into your service or accumulating unbounded heap memory.',
  },
  {
    q: 'Which runtimes and frameworks are supported today?',
    a: 'Java 21 (Spring Boot 3 / Spring MVC DispatcherServlet via ByteBuddy -javaagent) and Python 3.11+ (FastAPI / Starlette / ASGI 3.0). Both emit an identical canonical 14-field TelemetryEvent schema into one shared Collector.',
  },
]

export function FaqSection() {
  const [openIndex, setOpenIndex] = useState<number | null>(0)

  return (
    <section id="faq" className="border-t border-zinc-200 bg-[#fafaf9] py-28">
      <div className="mx-auto grid max-w-6xl grid-cols-1 gap-12 px-6 lg:grid-cols-12">
        <div className="lg:col-span-4">
          <h2 className="font-display text-3xl font-bold tracking-[-0.03em] text-zinc-950">
            Engineering questions
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-zinc-600">
            Architectural tradeoffs, memory bounds, and failure modes documented without hype.
          </p>
        </div>

        <div className="divide-y divide-zinc-200 border-y border-zinc-200 lg:col-span-8">
          {FAQS.map((item, idx) => {
            const isOpen = openIndex === idx
            return (
              <div key={item.q}>
                <button
                  onClick={() => setOpenIndex(isOpen ? null : idx)}
                  className="flex w-full items-center justify-between gap-4 py-5 text-left"
                >
                  <span className="text-sm font-medium text-zinc-950">{item.q}</span>
                  <Plus
                    className={`h-4 w-4 shrink-0 text-zinc-500 transition-transform ${
                      isOpen ? 'rotate-45 text-zinc-950' : ''
                    }`}
                  />
                </button>
                {isOpen && (
                  <p className="pb-6 pr-8 text-sm leading-relaxed text-zinc-600">{item.a}</p>
                )}
              </div>
            )
          })}
        </div>
      </div>
    </section>
  )
}
