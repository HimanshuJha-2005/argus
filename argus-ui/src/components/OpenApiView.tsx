import { useRef, useState, type ChangeEvent } from 'react'
import { Check, Copy, Download, Upload } from 'lucide-react'

interface OpenApiViewProps {
  spec: Record<string, unknown>
  isLiveMode: boolean
  onUploadContract: (contract: Record<string, unknown>) => Promise<void>
}

export function OpenApiView({ spec, isLiveMode, onUploadContract }: OpenApiViewProps) {
  const [copied, setCopied] = useState(false)
  const [uploadStatus, setUploadStatus] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const formatted = JSON.stringify(spec, null, 2)

  const handleCopy = async () => {
    await navigator.clipboard.writeText(formatted)
    setCopied(true)
    setTimeout(() => setCopied(false), 1800)
  }

  const handleDownload = () => {
    const blob = new Blob([formatted], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'openapi.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    try {
      const parsed = JSON.parse(await file.text()) as Record<string, unknown>
      await onUploadContract(parsed)
      setUploadStatus('Committed Contract loaded — Shadow Endpoints updated.')
    } catch {
      setUploadStatus('Invalid JSON Contract file.')
    }
  }

  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-950/70">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
        <div>
          <h2 className="text-sm font-semibold text-white">Living OpenAPI 3.1 Contract</h2>
          <p className="text-xs text-slate-400">
            Auto-synthesized locally from observed Endpoint schemas and status codes.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {isLiveMode && (
            <>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,application/json"
                onChange={handleFileChange}
                className="hidden"
              />
              <button
                onClick={() => fileInputRef.current?.click()}
                className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                <Upload className="h-3.5 w-3.5" />
                Compare Contract
              </button>
            </>
          )}
          <button
            onClick={handleCopy}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied!' : 'Copy JSON'}
          </button>
          <button
            onClick={handleDownload}
            className="flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
          >
            <Download className="h-3.5 w-3.5" />
            Download openapi.json
          </button>
        </div>
      </div>

      {uploadStatus && (
        <div className="border-b border-slate-800 bg-sky-950/30 px-4 py-2 text-xs text-sky-300">
          {uploadStatus}
        </div>
      )}

      <pre className="max-h-[520px] overflow-auto p-4 font-mono text-xs text-emerald-300">
        {formatted}
      </pre>
    </div>
  )
}
