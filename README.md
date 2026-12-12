# Assaheb — plateforme de services Internet

Application de marque blanche en français pour domaines, hébergement web, certificats SSL, organisations, partenaires, facturation et opérations. Le dépôt contient désormais une vitrine responsive, un client Supabase, un schéma PostgreSQL/RLS et des Edge Functions Supabase côté serveur. Le projet **ne se connecte pas à un compte DNA ou à un PSP tant que vous n’ajoutez pas leurs secrets et ne confirmez pas les schémas fournisseur**.

## Démarrage local

```bash
npm install
npm run dev
```

Sans variables publiques Supabase, l’application reste en **mode démo isolé** : recherche et commandes fictives, données de navigateur et aucun achat réel. Pour utiliser Supabase, copiez `.env.example` en `.env.local` et renseignez uniquement les valeurs publiques :

```dotenv
VITE_SUPABASE_URL=https://<votre-projet>.supabase.co
VITE_SUPABASE_ANON_KEY=<clé anon publique>
```

`npm run build` vérifie le build frontend. Le dépôt GitHub `assavendo/assaheb` est lié au projet Vercel `assaheb`. Le déploiement de production est `READY` sur `https://assaheb.vercel.app`; les variables publiques Supabase Vite sont configurées pour les environnements production, preview et développement. Des workflows GitHub Actions vérifient le build, publient les déploiements Vercel et peuvent déployer les Edge Functions. Pour activer ces déploiements automatiques, ajoutez les secrets `VERCEL_TOKEN` et `SUPABASE_ACCESS_TOKEN` dans les secrets Actions du dépôt. `public/_headers` fournit des en-têtes de sécurité pour un hébergement statique qui prend en charge ce format. Vérifiez les en-têtes équivalents sur votre hébergeur et ajustez le CSP au domaine de production et aux fournisseurs réellement retenus.

## Ce qui est codé

- Site public : accueil, recherche et suggestions de domaines, transfert entrant, catalogue TLD, hébergement, SSL, partenaires et centre d’aide.
- Catalogue public servi depuis `catalog_products` après synchronisation puis publication manuelle des prix. Les montants sont enregistrés en unités mineures entières.
- Auth Supabase : création de compte, connexion, vérification e-mail, MFA TOTP et accès admin protégé par le rôle et `aal2`. Le SDK stocke la session en `sessionStorage`, jamais le secret fournisseur.
- Devis recalculé serveur : la disponibilité domaine est vérifiée une seconde fois, les prix sont relus, les devis ont une expiration et les changements de prix ne sont pas acceptés silencieusement.
- Création atomique de commande depuis un devis, clé d’idempotence stable, états paiement/provisionnement séparés et journaux de rapprochement.
- Réservation/chiffrement applicatif AES-GCM des coordonnées titulaire, codes Auth/EPP et données SSL/hosting. La clé est exclusivement un secret Edge Function. Le CSR peut être transmis, la clé privée est rejetée.
- Adaptateur DNA centralisé côté Edge Functions : recherche, transfert à contrôler, synchro TLD/SSL/hosting, gestion domaine, opérations DNS/nameservers/DNSSEC, actions SSL, enregistrement/transfert après confirmation de paiement et provisionnement asynchrone hosting/domain.
- Webhooks PSP prévus avec signature propre à l’adaptateur, anti-rejeu, déduplication de l’événement, rapprochement montant/devise et file de fulfilment. La commande fournisseur ne part qu’après un événement de paiement vérifié.
- File de jobs transactionnelle (claim avec verrou, jobs morts après lease expiré, polling avec backoff pour domaines/hébergements) et interdiction de réessayer automatiquement une écriture amont ambiguë.
- RLS multi-organisation, rôles, tables privées fournisseur/finance/audit, accès client par propriétaire/organisation. Les coûts fournisseurs sont isolés du catalogue public.
- Espace client : services et détail de zone DNS en prévisualisation, gestion de compte/MFA, dashboard. Console admin : données de commandes réelles quand Supabase est actif, rôle admin + session MFA et action de synchronisation du catalogue.

## Migrations Supabase — appliquées au projet Assaheb

Les six migrations de `supabase/migrations/` ont été exécutées avec succès sur le projet Supabase **assaheb** (`uptjosrsiyfbqzyrsdne`, région `eu-west-1`). L’historique distant confirme les six versions, de `20261212120124` à `20261212120156`. Le schéma comprend profils, organisations/membres, catalogue et versions de prix, paniers/devis/commandes, domaines/DNS/DNSSEC, SSL, hébergement, paiements/factures, partenaires, support, audit, jobs et fonctions SQL atomiques. Aucun achat ni paiement réel n’a été lancé.

Les noms de fichiers locaux utilisent les mêmes versions que l’historique Supabase afin que `supabase db push` ne rejoue pas le schéma déjà appliqué. Pour un autre environnement, relisez les migrations et utilisez le workflow CLI standard :

```bash
supabase login
supabase link --project-ref <project-ref>
supabase db push
```

Le schéma applique des policies RLS strictes : les services et données financières sensibles ne sont pas inscriptibles depuis le navigateur. Avant toute mise en production, exécutez les tests multi-tenant/IDOR et vérifiez les policies. Aucun compte administrateur n’a été créé : un nouveau profil reçoit `customer`. Créez un utilisateur admin dédié, attribuez son rôle par un canal DB contrôlé, activez sa MFA, puis utilisez la console. Ne modifiez jamais le rôle depuis le navigateur.

## Déployer les Edge Functions

`supabase/config.toml` cible le projet Supabase Assaheb et configure les fonctions publiques (recherche et contrôle de transfert, protégées par limitation de débit) et celles qui nécessitent un JWT. Les onze Edge Functions sont actuellement publiées dans Supabase; leur fonctionnement réel dépend toutefois des secrets et des comptes fournisseurs. Le workflow GitHub peut republier les fonctions après configuration de `SUPABASE_ACCESS_TOKEN`. Ajoutez les secrets côté serveur Supabase (jamais dans `.env`, `VITE_*`, Git ou le bundle navigateur) :

```text
APP_ORIGIN=https://votre-domaine-public
DNA_API_BASE=https://ote.domainresellerapi.com/api/v1
DNA_API_KEY=...
DNA_RESELLER=...
RATE_LIMIT_PEPPER=<secret aléatoire long>
PII_ENCRYPTION_KEY=<32 octets aléatoires encodés en base64>
PII_ENCRYPTION_KEY_VERSION=v1
FULFILLMENT_WORKER_SECRET=<secret aléatoire long>
DEFAULT_TAX_BPS=0
PAYMENT_ADAPTER=stripe
STRIPE_SECRET_KEY=sk_test_...
STRIPE_WEBHOOK_SECRET=whsec_...
```

`SUPABASE_URL`, `SUPABASE_ANON_KEY` et `SUPABASE_SERVICE_ROLE_KEY` sont des secrets côté Edge Runtime (ne copiez jamais le service-role key côté navigateur). En staging, utilisez les clés DNA OTE. En production, remplacez la base URL et les clés après confirmation de DNA et IP allowlist. Limitez `APP_ORIGIN` au domaine exact.

```bash
supabase functions deploy domain-search
supabase functions deploy domain-transfer-check
supabase functions deploy create-quote
supabase functions deploy create-order
supabase functions deploy create-payment
supabase functions deploy payment-webhook
supabase functions deploy catalog-sync
supabase functions deploy catalog-price
supabase functions deploy domain-action
supabase functions deploy ssl-action
supabase functions deploy fulfill-paid-order
```

## Contrat Domain Name API à confirmer avec DNA

L’adaptateur utilise la base `/api/v1/`, les en-têtes indiqués dans le cahier (`X-API-KEY`, `__reseller`, `X-Correlation-ID`) et les familles d’endpoints spécifiées. Les routes de base sont isolées dans `_shared/platform.ts`, `catalog-sync`, `domain-action`, `ssl-action` et `fulfill-paid-order`. Les chemins/colonnes de mapping sont configurables par secret d’environnement (`DNA_*_PATH`, `DNA_*_FIELD`).

La documentation fournie précise de vérifier les schémas, les champs, les enums, les versions et les scopes exacts avec DNA. **Le connecteur ne prétend pas que des noms de champs supposés sont universels.** Vérifiez en OTE les mappings par défaut — `domainName`, `authCode`, `period`, `contacts`, `productId`, `csr`, `serviceId` — et remplacez-les par les clés exactes documentées pour votre compte avant toute commande réelle. Validez aussi les réponses du catalogue (prix de revient, devises, périodes, attributs TLD) : l’import ne publie jamais un nouveau prix par défaut et ne choisit pas une marge à votre place.

Les tâches catalogue créent des produits non publiés, stockent les coûts fournisseur dans une table privée et gardent l’éventuel prix de vente configuré séparément. Après synchronisation, l’admin doit saisir un tarif et le publier au moyen de la fonction `catalog-price` sous MFA. Le prix publié doit être supérieur ou égal au coût fournisseur et le catalogue doit être frais. Le prix de renouvellement est séparé.

L’OTE ne permettant pas certaines écritures DNS selon le cahier, testez celles-ci via mock puis domaine de test contrôlé. Les chemins DNS/glue, options par TLD, paramètres de contact, détails SSL/hosting, limites API et codes de statut doivent être confirmés avec le fournisseur. Les résultats inconnus restent en `manual_review`, pas en succès.

## Paiements Stripe et provisionnement

Le prestataire choisi pour le paiement est **Stripe**. L’adaptateur Stripe est implémenté dans `_shared/payment-adapter.ts`: il crée une Checkout Session hébergée par Stripe, utilise une clé d’idempotence, vérifie la signature HMAC du webhook avec fenêtre anti-rejeu, ignore les événements sans règlement confirmé et ne manipule jamais les numéros de carte dans Assaheb. La base ne passe une commande à payée qu’après validation serveur du webhook et rapprochement exact du montant et de la devise.

À faire par le propriétaire du compte Stripe, une fois le code déployé :

1. Dans Stripe, commencer par utiliser les **clés de test** `sk_test_...` et configurer un endpoint webhook à `https://uptjosrsiyfbqzyrsdne.supabase.co/functions/v1/payment-webhook`.
2. Abonner l’endpoint à `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed` et `checkout.session.expired`.
3. Copier la clé API secrète dans le secret Supabase `STRIPE_SECRET_KEY`, et le secret de signature de cet endpoint (`whsec_...`) dans `STRIPE_WEBHOOK_SECRET`. Définir `PAYMENT_ADAPTER=stripe` dans les secrets Edge Functions. Ne jamais placer ces valeurs dans Vercel, `VITE_*`, le dépôt ou le navigateur.
4. Effectuer un parcours complet en mode test, vérifier le webhook dans Stripe et l’état de la commande dans Supabase. N’utiliser les clés `sk_live_...` et le webhook live qu’après validation du compte, de la devise, des tarifs, des conditions de remboursement et des obligations fiscales.

Le worker de fulfillment est aussi prêt à consommer la file transactionnelle après un paiement signé. Le workflow `.github/workflows/run-fulfillment-worker.yml` l’appelle toutes les cinq minutes et traite jusqu’à dix tâches par exécution. Pour l’activer, ajouter dans les secrets GitHub Actions le même `FULFILLMENT_WORKER_SECRET` que dans Supabase. Les commandes de domaines, SSL et hosting utilisent ensuite DNA : le scheduler ne remplace pas les clés DNA ni les vérifications OTE. Le provisionnement de panneaux cPanel/Plesk, les remboursements et litiges Stripe et les règles fiscales doivent être validés/configurés séparément avant la vente réelle.

## Limites explicites avant mise en production

- Les migrations SQL ont été appliquées au projet Supabase Assaheb. Les clés DNA et Stripe, l’allowlist IP, le domaine personnalisé et les règles fiscales restent à configurer.
- L’adaptateur Stripe et le webhook sont codés, mais aucun paiement ne peut aboutir avant la configuration des secrets Stripe et un test réussi. Aucun fournisseur n’est appelé avant confirmation PSP.
- Le catalogue d’exemples du mode démo n’est pas le vrai catalogue. En mode Supabase, les prix sont cachés tant que produits/prix n’ont pas été synchronisés et publiés par l’admin.
- Les schémas d’API DNA doivent être validés en OTE. Les jobs ambigus passent en revue manuelle ; pas de retry fournisseur à l’aveugle.
- Génération PDF légale, règles de taxes par pays, stockage privé/antivirus des documents, facturation locale, templates e-mail/SMTP, SMS/WhatsApp, migrations assistées, emails inclus cPanel/Plesk, analytics consentis, statut de service/CMS, offres de mail autonomes et backorders ne sont pas opérationnels tant que leurs fournisseurs et politiques ne sont pas ajoutés.
- Les en-têtes, RLS, MFA et migrations doivent être audités dans votre projet ; un audit/pentest, test de restauration, revue ASVS 5.0 L2 et validation WCAG 2.2 AA restent indispensables avant lancement.

## Fonctions Supabase incluses

- `domain-search`, `domain-transfer-check` : proxy DNA serveur, validation, limitations de débit, réponses normalisées, aucun prix fournisseur exposé.
- `create-quote`, `create-order` : disponibilité/prix revalidés, coordonnées privées chiffrées, consentements, clé d’idempotence, ligne de rapprochement.
- `catalog-sync`, `catalog-price` : synchronisation catalogue protégée par rôle admin + MFA, prix fournisseur privé, publication explicite auditée.
- `domain-action`, `ssl-action` : actions sur ressource possédée, MFA sur opérations sensibles, appels fournisseur en liste d’autorisation, no-store et état ambigu à rapprocher.
- `create-payment`, `payment-webhook` : Checkout Stripe hébergé, vérification de signature et anti-rejeu; restent inactifs tant que les clés secrètes ne sont pas configurées.
- `fulfill-paid-order` : worker protégé par secret, registres/domaines/transferts et création async hosting, déclenché périodiquement par GitHub Actions après configuration du secret. Toute réponse fournisseur inconnue n’est jamais interprétée comme réussite.
