# sentinel-core (Rust)

Cœur natif de SentinelAV, zéro dépendance externe (Aho-Corasick + entropie maison).

## Build

```bash
# Windows (rustup installé) :
cargo build --release          # -> target\release\sentinel_core.dll
# Linux/macOS :
cargo build --release          # -> libsentinel_core.so / .dylib
```

## Utilisation

La bibliothèque est chargée automatiquement par `sentinel/rustcore.py` via ctypes.
Si elle est absente, SentinelAV retombe sur l'implémentation Python (résultats identiques,
vérifiés par `tests/test_rustcore.py`).

## ABI

- `core_init(rules)` — règles `"name\x1fpattern\x1fci\x1e"` (ci=1 → insensible à la casse)
- `core_scan(data, len)` → noms des règles trouvées (`\x1f`-séparés), NULL si aucune
- `core_entropy(data, len)` → f64
- `core_free_string(ptr)`
