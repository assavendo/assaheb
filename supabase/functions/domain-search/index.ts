import { adminClient, dnaRequest, errorJson, json, preflight, rateAllowed, safeError, sha256 } from '../_shared/platform.ts';

const validDomain = (input: string) => {
  const value = input.trim().replace(/\.$/, '').toLowerCase();
  if (!value || value.length > 253 || /\s|\/|@/.test(value) || !value.includes('.')) return null;
  const labels = value.split('.');
  if (labels.some((part) => !part || part.length > 63 || !/^[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?$/u.test(part))) return null;
  return value;
};
const first = (obj: Record<string, unknown>, names: string[]) => names.map((name) => obj[name]).find((x) => x !== undefined && x !== null);
function findRows(payload: unknown): Record<string, unknown>[] {
  if (Array.isArray(payload)) return payload.filter((x): x is Record<string, unknown> => !!x && typeof x === 'object');
  if (!payload || typeof payload !== 'object') return [];
  const object = payload as Record<string, unknown>;
  for (const key of ['domains','results','items','data','result']) {
    const value = object[key];
    if (Array.isArray(value)) return value.filter((x): x is Record<string, unknown> => !!x && typeof x === 'object');
    if (value && typeof value === 'object') { const nested = findRows(value); if (nested.length) return nested; }
  }
  return [object];
}
function normalize(row: Record<string, unknown>) {
  const name = first(row, ['domainName','DomainName','domain','Domain','fqdn','FQDN']);
  const flag = first(row, ['available','isAvailable','Available','IsAvailable','is_available']);
  const status = String(first(row, ['status','Status','availability','Availability']) ?? '').toLowerCase();
  let availability = 'unknown';
  if (typeof flag === 'boolean') availability = flag ? 'available' : 'unavailable';
  else if (['available','free','success'].includes(status)) availability = 'available';
  else if (['unavailable','taken','registered','reserved'].includes(status)) availability = 'unavailable';
  const tld = typeof name === 'string' && name.includes('.') ? `.${name.split('.').at(-1)!.toLowerCase()}` : null;
  return { name: typeof name === 'string' ? name.toLowerCase() : null, availability, premium: Boolean(first(row, ['premium','isPremium','IsPremium'])), tld };
}
Deno.serve(async (req) => {
  const pre = preflight(req); if (pre) return pre;
  if (req.method !== 'POST') return errorJson('method_not_allowed','Méthode non autorisée.',405);
  try {
    const client = adminClient();
    const body = await req.json();
    const candidates: string[] = Array.isArray(body.domains) ? body.domains : [body.domain];
    if (!candidates.length || candidates.length > 30 || candidates.some((x) => typeof x !== 'string')) return errorJson('invalid_request','Fournissez de 1 à 30 noms de domaine.',400);
    const domains = candidates.map(validDomain);
    if (domains.some((x) => !x)) return errorJson('invalid_domain','Un ou plusieurs noms de domaine sont invalides.',400);
    const ip = (req.headers.get('x-forwarded-for') ?? 'unknown').split(',')[0].trim();
    const pepper = Deno.env.get('RATE_LIMIT_PEPPER');
    if (!pepper) return errorJson('server_not_configured','Le service doit être configuré avant les recherches publiques.',503);
    const bucket = `domain-search:${await sha256(`${pepper}:${ip}`)}`;
    if (!await rateAllowed(client,bucket,30,600)) return errorJson('rate_limited','Trop de recherches. Réessayez dans quelques minutes.',429);

    const singleField = Deno.env.get('DNA_SEARCH_FIELD') ?? 'domainName';
    const bulkField = Deno.env.get('DNA_BULK_SEARCH_FIELD') ?? 'domains';
    const path = domains.length > 1 ? (Deno.env.get('DNA_BULK_SEARCH_PATH') ?? '/domains/bulk-search') : (Deno.env.get('DNA_SEARCH_PATH') ?? '/domains/search');
    const payload = domains.length > 1 ? { [bulkField]: domains } : { [singleField]: domains[0] };
    const upstream = await dnaRequest(path,'POST',payload);
    if (!upstream.response.ok) {
      console.warn('dna_domain_search_failed',{status:upstream.response.status,correlationId:upstream.correlationId});
      return json({error:{code:'provider_error',message:'La vérification est temporairement indisponible. Aucun achat n’a été lancé.'},correlationId:upstream.correlationId},502);
    }
    const rows = findRows(upstream.data).map(normalize);
    const normalized = rows.filter((row) => row.name);
    const results = [];
    for (const domain of domains as string[]) {
      const upstreamRow = normalized.find((row) => row.name === domain) ?? (domains.length === 1 ? normalized[0] : undefined);
      const tld = `.${domain.split('.').at(-1)!.toLowerCase()}`;
      const { data: product } = await client.from('catalog_products').select('sku,currency,sale_price_minor,renewal_price_minor,transfer_price_minor,billing_period_months,periods_allowed,last_synced_at,stale_after,metadata').eq('product_type','domain').eq('sku',tld).eq('published',true).eq('active',true).maybeSingle();
      const fresh = !!product && (!product.stale_after || Date.parse(product.stale_after) > Date.now());
      results.push({
        domain,
        availability: upstreamRow?.availability ?? 'unknown',
        premium: upstreamRow?.premium ?? false,
        price: fresh && product.sale_price_minor !== null ? { amountMinor: product.sale_price_minor, currency: product.currency, periodMonths: product.billing_period_months, renewalAmountMinor: product.renewal_price_minor, transferAmountMinor: product.transfer_price_minor } : null,
        priceStale: !fresh,
        rules: fresh ? product.metadata : null,
      });
    }
    return json({results,source:'domain-name-api',checkedAt:new Date().toISOString(),correlationId:upstream.correlationId});
  } catch (error) { return safeError(error); }
});
