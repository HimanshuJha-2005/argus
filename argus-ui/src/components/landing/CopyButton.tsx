import { useEffect, useRef, useState } from 'react'

interface CopyButtonProps {
  value: string
  label: string
  text?: string
  primary?: boolean
}

export function CopyButton({ value, label, text = 'Copy', primary = false }: CopyButtonProps) {
  const [message, setMessage] = useState('')
  const timeout = useRef<number | undefined>(undefined)

  useEffect(() => () => window.clearTimeout(timeout.current), [])

  async function copy() {
    window.clearTimeout(timeout.current)
    try {
      await navigator.clipboard.writeText(value)
      setMessage('Copied')
    } catch {
      setMessage('Copy failed. Select the code manually.')
    }
    timeout.current = window.setTimeout(() => setMessage(''), 1800)
  }

  return (
    <span className="copy-wrap">
      <button
        type="button"
        className={primary ? 'key key--primary' : 'key key--sm'}
        onClick={copy}
        aria-label={label}
      >
        {message === 'Copied' ? 'Copied' : text}
      </button>
      {message && message !== 'Copied' && (
        <span className="copy-feedback" role="status" aria-live="polite">
          {message}
        </span>
      )}
    </span>
  )
}
