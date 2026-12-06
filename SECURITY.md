# Politique de sécurité — SentinelAV

## Signaler une vulnérabilité

Merci de ne PAS ouvrir d'issue publique pour une faille de sécurité.
Contact : via le profil GitHub **Arian041** (ou ariano41@users.noreply.github.com).
Réponse sous 72 h. Merci d'inclure : version, OS, preuve de concept, impact estimé.

## Bonnes pratiques intégrées

- **Anti-tampering** : manifeste SHA-256 des fichiers (`sentinel/tamper.py`), vérifié au démarrage
- **Quarantaine durcie** : fichiers en lecture seule + ACL restreintes (icacls)
- **Mises à jour de signatures vérifiées** : empreinte SHA-256 épinglée (`signature_update_pin_sha256`)
- **Défense en profondeur** : le scanner tourne avec les droits de l'utilisateur (pas admin)
- **Pas de télémétrie** : aucune donnée ne sort sans opt-in explicite (réputation VT = hash seul)

## Limites connues

- La protection temps réel est en user-mode (pas de pilote noyau) : un malware avec
  droits admin peut la désactiver. Le pilote noyau est sur la roadmap (nécessite WDK + certificat EV).
- Aucun antivirus ne détecte 100 % des malwares (zero-days) — d'où les couches heuristiques/ML.
