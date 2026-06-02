import { useEffect, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Activity, Copy, Moon, Shield, Sun, Terminal } from 'lucide-react'
import { toast } from 'sonner'
import { get, post } from './services/api'

type Dashboard = {
  operations: number
  recent_activity: string[]
  system: {
    status: string
  }
}

function Card(props: { title: string; children: React.ReactNode }) {
  return (
    <section className="card">
      <h2>{props.title}</h2>
      {props.children}
    </section>
  )
}

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark')

  useEffect(() => {
    const savedTheme = localStorage.getItem('theme') as 'dark' | 'light' | null
    const initialTheme = savedTheme ?? 'dark'

    setTheme(initialTheme)
    document.documentElement.classList.toggle('light', initialTheme === 'light')
  }, [])

  const toggleTheme = () => {
    const nextTheme = theme === 'dark' ? 'light' : 'dark'

    setTheme(nextTheme)
    localStorage.setItem('theme', nextTheme)
    document.documentElement.classList.toggle('light', nextTheme === 'light')
  }

  const dash = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => get<Dashboard>('/dashboard'),
  })

  const [password, setPassword] = useState('')

  const gen = useMutation({
    mutationFn: () =>
      post<{ passwords: string[] }>('/password/generate', {
        length: 20,
        count: 1,
        include_uppercase: true,
        include_lowercase: true,
        include_digits: true,
        include_symbols: true,
      }),
    onSuccess: data => setPassword(data.passwords[0]),
  })

  const analyze = useMutation({
    mutationFn: (password: string) => post<any>('/password/analyze', { password }),
  })

  const [b64, setB64] = useState('')

  const enc = useMutation({
    mutationFn: (data: string) => post<any>('/base64/encode', { data }),
  })

  const dec = useMutation({
    mutationFn: (data: string) => post<any>('/base64/decode', { data }),
  })

  const [ip, setIp] = useState('')

  const ipq = useMutation({
    mutationFn: (value: string) => post<any>('/ip/analyze', { value, sample_size: 5 }),
  })

  const [scan, setScan] = useState({
    target: 'localhost',
    ports: 'common',
  })

  const scanq = useMutation({
    mutationFn: () =>
      post<any>('/ports/scan', {
        ...scan,
        timeout: 1,
        max_workers: 50,
      }),
  })

  const copy = (value: string) => {
    navigator.clipboard.writeText(value).then(() => toast.success('Copié'))
  }

  return (
    <main className="min-h-screen">
      <header className="hero">
        <div>
          <p className="eyebrow">
            <Shield /> Security Toolbox
          </p>
          <h1>Cybersecurity SaaS Dashboard</h1>
          <p>
            Suite professionnelle FastAPI + React pour mots de passe, hash,
            Base64, ports, intégrité et IP.
          </p>
        </div>

        <button className="theme-toggle" onClick={toggleTheme}>
          {theme === 'dark' ? <Sun /> : <Moon />}
          {theme === 'dark' ? 'Mode light' : 'Mode dark'}
        </button>
      </header>

      <section className="grid stats">
        <div>
          <Activity /> Opérations <b>{dash.data?.operations ?? 7}</b>
        </div>
        <div>
          <Terminal /> Système <b>{dash.data?.system.status ?? '...'}</b>
        </div>
        <div>
          <Shield /> Sécurité <b>Rate limit</b>
        </div>
      </section>

      <section className="grid tools">
        <Card title="Générateur de mots de passe">
          <button onClick={() => gen.mutate()}>Générer</button>
          <input
            value={password}
            onChange={event => setPassword(event.target.value)}
            placeholder="Mot de passe"
          />
          <button onClick={() => copy(password)}>
            <Copy /> Copier
          </button>
          <button onClick={() => analyze.mutate(password)}>Analyser</button>
          {analyze.data && <pre>{JSON.stringify(analyze.data, null, 2)}</pre>}
        </Card>

        <Card title="Base64 strict">
          <textarea value={b64} onChange={event => setB64(event.target.value)} />
          <button onClick={() => enc.mutate(b64)}>Encoder</button>
          <button onClick={() => dec.mutate(b64)}>Décoder</button>
          <pre>{enc.data?.result ?? dec.data?.result}</pre>
        </Card>

        <Card title="Validation IP / CIDR">
          <input
            value={ip}
            onChange={event => setIp(event.target.value)}
            placeholder="192.168.1.1 ou 2001:db8::/64"
          />
          <button onClick={() => ipq.mutate(ip)}>Analyser</button>
          <pre>{ipq.data && JSON.stringify(ipq.data, null, 2)}</pre>
        </Card>

        <Card title="Scanner de ports">
          <input
            value={scan.target}
            onChange={event => setScan({ ...scan, target: event.target.value })}
          />
          <input
            value={scan.ports}
            onChange={event => setScan({ ...scan, ports: event.target.value })}
          />
          <button onClick={() => scanq.mutate()}>Scanner</button>
          <progress value={scanq.isPending ? 60 : 100} max={100} />
          <pre>{scanq.data && JSON.stringify(scanq.data.open_ports, null, 2)}</pre>
        </Card>

        <Card title="Hash & intégrité">
          <p>
            Upload disponible via Swagger: /docs. MD5/SHA1 affichent des
            avertissements visibles.
          </p>
        </Card>

        <Card title="Activité récente">
          <ul>
            {dash.data?.recent_activity.map(item => <li key={item}>{item}</li>)}
          </ul>
        </Card>
      </section>
    </main>
  )
}