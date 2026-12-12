import { createClient } from '@supabase/supabase-js';

const url = import.meta.env.VITE_SUPABASE_URL?.trim();
const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY?.trim();
export const supabaseConfigured = Boolean(url && anonKey);
export const supabase = supabaseConfigured
  ? createClient(url, anonKey, {
      auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: true, storage: window.sessionStorage },
      global: { headers: { 'X-Client-Info': 'assaheb-web/1.0' } },
    })
  : null;

export function edgeErrorMessage(error, data) {
  const message = data?.error?.message || error?.message || 'Le service est momentanément indisponible.';
  return String(message).replace(/https?:\/\/\S+/g, '').slice(0, 240);
}

export async function invokePlatform(name, body, headers = {}) {
  if (!supabase) throw new Error('Supabase n’est pas configuré. Ajoutez les variables VITE_SUPABASE_URL et VITE_SUPABASE_ANON_KEY.');
  const { data, error } = await supabase.functions.invoke(name, { body, headers });
  if (error) throw new Error(edgeErrorMessage(error, data));
  if (data?.error) throw new Error(edgeErrorMessage(null, data));
  return data;
}
