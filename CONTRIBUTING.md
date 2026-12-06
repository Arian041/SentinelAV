# Contribuer à SentinelAV

Merci ! Quelques règles simples :

1. **Tests** : `python tests/test_detection.py` (53 tests) et `python tests/test_rustcore.py` doivent passer.
2. **Style** : Python clair, commentaires en français acceptés, pas de dépendance externe ajoutée sans discussion.
3. **Signatures** : ajoutez vos règles dans `signatures/signatures.json` (poids < 20 = signal faible, non remonté seul).
4. **YARA** : règles dans `signatures/yara/*.yar`.
5. **PR** : une PR = un sujet, description + capture d'écran pour la GUI.

## Lancer en dev

```bash
python sentinelav.py            # GUI
python sentinelav.py demo       # CLI sur le dossier de démo
python tests/test_detection.py  # tests
cd core && cargo build --release  # cœur Rust (optionnel, fallback auto)
```

## Roadmap ouverte

Voir le README (roadmap) : pilote noyau, ML entraîné, empaquetages natifs, VSS restore.
