import { useState } from 'react'
import { Copy, Check } from 'lucide-react'

export function CopyButton({ value, label }: { value: string, label: string }) {
  const [message, setMessage] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setMessage('Copied')
    } catch {
      setMessage('Copy failed')
    }
    setTimeout(() => setMessage(''), 2000)
  }
  return <button className="copy" onClick={copy} aria-label={label}>
    {message === 'Copied' ? <Check size={16}/> : <Copy size={16}/>}
    <span aria-live="polite">{message}</span>
  </button>
}
