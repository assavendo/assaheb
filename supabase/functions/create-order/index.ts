import { adminClient, errorJson, json, preflight, safeError, userFromRequest } from '../_shared/platform.ts';
Deno.serve(async(req)=>{
 const pre=preflight(req);if(pre)return pre;
 if(req.method!=='POST')return errorJson('method_not_allowed','Méthode non autorisée.',405);
 try{
  const user=await userFromRequest(req);if(!user)return errorJson('unauthorized','Authentification requise.',401);if(!user.email_confirmed_at)return errorJson('email_verification_required','Vérifiez votre adresse e-mail avant de commander.',403);
  const {quoteId,acceptPrice}=await req.json();const idem=req.headers.get('idempotency-key');
  if(typeof quoteId!=='string'||!/^[-a-f0-9]{36}$/i.test(quoteId)||typeof idem!=='string'||idem.length<16||idem.length>120)return errorJson('invalid_request','Identifiant de devis ou clé d’idempotence invalide.',400);
  if(acceptPrice!==true)return errorJson('price_confirmation_required','Confirmez explicitement le montant du devis.',409);
  const db=adminClient();
  const {data,error}=await db.rpc('create_order_from_quote',{p_quote_id:quoteId,p_user_id:user.id,p_idempotency_key:idem});
  if(error){
    const code=error.message??'';
    if(code.includes('quote_not_found'))return errorJson('quote_not_found','Devis introuvable.',404);
    if(code.includes('quote_expired'))return errorJson('quote_expired','Le devis a expiré. Recalculez le panier.',409);
    if(code.includes('quote_already_used'))return errorJson('quote_already_used','Ce devis a déjà été utilisé.',409);
    if(code.includes('invalid_idempotency_key'))return errorJson('invalid_request','Clé d’idempotence invalide.',400);
    throw error;
  }
  return json({...data,paymentAdapterConfigured:false,message:'Commande créée, aucun paiement ni envoi au fournisseur n’a eu lieu. Connectez un PSP et validez son webhook avant tout provisionnement.'},data?.reused?200:201);
 }catch(error){return safeError(error);}
});
