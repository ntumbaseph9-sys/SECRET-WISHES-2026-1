# SECRET WISHES 2026

Site privé d'échange de vœux / Secret Santa, conçu pour être déployé sur Netlify.

## Déploiement

1. Dans Netlify, choisir **Add new site → Import an existing project**.
2. Connecter GitHub et sélectionner `ntumbaseph9-sys/SECRET-WISHES-2026-1`.
3. Laisser les paramètres de build par défaut. Le fichier `netlify.toml` configure le dossier public et les fonctions.
4. Dans **Site configuration → Environment variables**, créer :
   - `SESSION_SECRET` : une chaîne aléatoire longue d'au moins 32 caractères.
   - `ADMIN_SETUP_KEY` : une autre chaîne secrète d'au moins 20 caractères.
5. Déclencher le déploiement.
6. Ouvrir le site. Le lien Administration permet de créer le mot de passe admin avec `ADMIN_SETUP_KEY`. Garder cette clé secrète.

Les deux valeurs sont à créer et conserver dans Netlify uniquement. Ne jamais les mettre dans GitHub ni les envoyer dans un message.

## Fonctionnement

- L'administrateur ajoute les participants et remet à chacun son code personnel affiché une seule fois.
- Le tirage attribue à chaque personne un destinataire différent, sans auto-attribution.
- Chaque participant ne voit que son propre destinataire.
- Netlify Blobs conserve les données côté serveur.

**Important :** cette version est une première base fonctionnelle, mais elle doit être testée sur le site Netlify avant de distribuer les codes aux participants.