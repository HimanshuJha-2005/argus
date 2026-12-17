import { useEffect, useRef, useState } from 'react'
import { Copy, Check } from 'lucide-react'

export function CopyButton({ value, label }: { value: string, label: string }) {
  const [message, setMessage] = useState('')
  const timeout = useRef<number | undefined>(undefined)
  useEffect(() => () => window.clearTimeout(timeout.current), [])
  async function copy() {
    window.clearTimeout(timeout.current)
    try {
      await navigator.clipboard.writeText(value)
      setMessage('Copied')
    } catch {
      setMessage('Copy failed. Select the code and copy it manually.')
    }
    timeout.current = window.setTimeout(() => setMessage(''), 2000)
  }
  return <button className="copy" onClick={copy} aria-label={label}>
    {message === 'Copied' ? <Check size={16}/> : <Copy size={16}/>}
    <span aria-live="polite">{message}</span>
  </button>
}
