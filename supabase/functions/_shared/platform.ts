import { createClient, SupabaseClient } from 'npm:@supabase/supabase-js@2';

const allowedOrigin = Deno.env.get('APP_ORIGIN') ?? '';
export const corsHeaders = {
  'Access-Control-Allow-Origin': allowedOrigin || 'null',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, idempotency-key',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Vary': 'Origin',
};
export const json = (body: unknown, status = 200, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, ...extra, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
export const errorJson = (code: string, message: string, status: number) => json({ error: { code, message } }, status);
export function preflight(req: Request) {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.headers.get('origin') && allowedOrigin !== '*' && req.headers.get('origin') !== allowedOrigin) return errorJson('origin_not_allowed', 'Origine non autorisée.', 403);
  return null;
}
export function adminClient(): SupabaseClient {
  const url = Deno.env.get('SUPABASE_URL');
  const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
  if (!url || !key) throw new Error('supabase_server_not_configured');
  return createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } });
}
export async function authContext(req: Request) {
  const authorization = req.headers.get('authorization');
  if (!authorization?.startsWith('Bearer ')) return null;
  const token = authorization.slice(7);
  const client = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });
  const [{ data: userData, error: userError }, { data: claimsData, error: claimsError }] = await Promise.all([client.auth.getUser(token), client.auth.getClaims(token)]);
  if (userError || claimsError || !userData.user || !claimsData?.claims) return null;
  return { user: userData.user, claims: claimsData.claims as Record<string, unknown> };
}
export async function userFromRequest(req: Request) {
  return (await authContext(req))?.user ?? null;
}
export async function isAdmin(client: SupabaseClient, userId: string) {
  const { data, error } = await client.from('profiles').select('role,status').eq('id', userId).maybeSingle();
  if (error) throw error;
  return !!data && ['admin', 'super_admin'].includes(data.role) && data.status === 'active';
}
export async function sha256(value: string) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
export async function rateAllowed(client: SupabaseClient, key: string, limit: number, seconds: number) {
  const { data, error } = await client.rpc('consume_rate_limit', { p_bucket_key: key, p_limit: limit, p_window_seconds: seconds });
  if (error) throw error;
  return data === true;
}

export function dnaConfig() {
  const apiKey = Deno.env.get('DNA_API_KEY');
  const reseller = Deno.env.get('DNA_RESELLER');
  const base = Deno.env.get('DNA_API_BASE') ?? 'https://ote.domainresellerapi.com/api/v1';
  if (!apiKey || !reseller) throw new Error('dna_not_configured');
  const normalized = base.replace(/\/$/, '');
  if (!normalized.startsWith('https://')) throw new Error('dna_base_must_use_https');
  return { apiKey, reseller, base: normalized };
}
export async function dnaRequest(path: string, method = 'POST', payload?: unknown, correlationId = crypto.randomUUID()) {
  const config = dnaConfig();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const response = await fetch(`${config.base}${path.startsWith('/') ? path : `/${path}`}`, {
      method,
      signal: controller.signal,
      headers: {
        'Accept': 'application/json', 'Content-Type': 'application/json',
        'X-API-KEY': config.apiKey, '__reseller': config.reseller, 'X-Correlation-ID': correlationId,
      },
      ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
    });
    const text = await response.text();
    let data: unknown;
    try { data = text ? JSON.parse(text) : {}; } catch { data = { message: 'Réponse fournisseur non JSON' }; }
    return { response, data, correlationId };
  } finally { clearTimeout(timer); }
}
export function safeError(error: unknown) {
  const message = error instanceof Error ? error.message : 'unknown_error';
  if (message.includes('dna_not_configured')) return errorJson('provider_not_configured', 'Le connecteur de domaines n’est pas configuré côté serveur.', 503);
  if (message.includes('supabase_server_not_configured')) return errorJson('server_not_configured', 'La configuration serveur Supabase est incomplète.', 503);
  if (message.includes('stripe_secret_key_not_configured')||message.includes('stripe_webhook_secret_not_configured')) return errorJson('payment_not_configured', 'Les clés Stripe doivent être configurées côté serveur avant tout paiement.', 503);
  if (message.includes('payment_adapter_')) return errorJson('payment_adapter_not_configured', 'Le PSP n’a pas encore d’adaptateur implémenté et configuré ; aucun paiement n’a été créé.', 503);
  if (message.includes('pii_encryption_key_not_configured')||message.includes('pii_encryption_key_must_be_32_bytes')) return errorJson('pii_encryption_not_configured', 'Le chiffrement applicatif des données de titulaire doit être configuré côté serveur.', 503);
  console.error('edge_function_error', { code: message.slice(0, 100) });
  return errorJson('internal_error', 'Une erreur interne est survenue. Réessayez plus tard.', 500);
}
