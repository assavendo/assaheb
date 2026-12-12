import { adminClient, authContext, errorJson, isAdmin, json, preflight, safeError } from '../_shared/platform.ts';
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const auth=await authContext(req);if(!auth)return errorJson('unauthorized','Authentification requise.',401);
  const db=adminClient();if(!await isAdmin(db,auth.user.id))return errorJson('forbidden','Accès réservé à l’administration.',403);
  if(auth.claims.aal!=='aal2')return errorJson('mfa_required','Une session MFA de niveau 2 est obligatoire.',403);
  const {sku,salePriceMinor,renewalPriceMinor,transferPriceMinor,publish}=await req.json();
  if(typeof sku!=='string'||sku.length>120||!Number.isSafeInteger(salePriceMinor)||salePriceMinor<1||typeof publish!=='boolean')return errorJson('invalid_price','Produit, prix de vente ou statut de publication invalide.',400);
  for(const value of [renewalPriceMinor,transferPriceMinor])if(value!==null&&value!==undefined&&(!Number.isSafeInteger(value)||value<0))return errorJson('invalid_price','Prix de renouvellement ou de transfert invalide.',400);
  const {data:product,error}=await db.from('catalog_products').select('id').eq('sku',sku).eq('provider','dna').maybeSingle();
  if(error)throw error;if(!product)return errorJson('not_found','Produit catalogue introuvable.',404);
  const {data,error:saveError}=await db.rpc('admin_set_catalog_price',{p_product_id:product.id,p_actor_id:auth.user.id,p_sale_price_minor:salePriceMinor,p_renewal_price_minor:renewalPriceMinor??null,p_transfer_price_minor:transferPriceMinor??null,p_publish:publish});
  if(saveError){const m=saveError.message??'';if(m.includes('price_below_provider_cost'))return errorJson('margin_invalid','Publication refusée : le prix doit couvrir le coût fournisseur synchronisé.',409);if(m.includes('catalog_stale'))return errorJson('stale_catalog','Synchronisez d’abord le catalogue fournisseur.',409);if(m.includes('product_not_found'))return errorJson('not_found','Produit catalogue introuvable.',404);throw saveError;}
  return json(data);
 }catch(error){return safeError(error);}
});
