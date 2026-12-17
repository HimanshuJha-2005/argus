import { LandingPage } from './components/LandingPage'

export function App() {
  return <LandingPage guide={/^\/quickstart\/?$/.test(window.location.pathname)} />
}

export default App
