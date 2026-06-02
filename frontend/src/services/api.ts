const API = import.meta.env.VITE_API_URL ?? 'http://localhost:8000/api'
export async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await fetch(`${API}${path}`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)})
  if (!res.ok) throw new Error((await res.json()).detail ?? 'Erreur API')
  return res.json()
}
export async function get<T>(path:string):Promise<T>{ const res=await fetch(`${API}${path}`); if(!res.ok) throw new Error('Erreur API'); return res.json() }
