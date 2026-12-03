# Política de versionado (REL-002)

SemVer 2.0 con sufijo de línea de fork:

- **MAJOR**: ruptura de configuración, extensiones Lua o compatibilidad con Steam.
- **MINOR**: funcionalidad nueva compatible.
- **PATCH**: correcciones y hardening.
- **Pre-releases**: `-alpha.N`, `-beta.N`, `-rc.N`.
- **Esquema de fork**: `vUPSTREAM-fork.N` mientras el fork siga a upstream (p.ej. `v1.1.1-fork.2` = upstream v1.1.1 + merges + hardening propio, iteración N). Si el fork diverge de base upstream, pasará a versionado propio `vX.Y.Z` con entrada en CHANGELOG.

Reglas:
- Toda release nace de un tag protegido y se construye en CI — nunca en un equipo personal (REL-008).
- El canal de updates consumirá los mismos artefactos publicados, promovidos sin recompilar.
- Los hashes SHA-256 se publican con cada release y deben ser reproducibles (PORT-002, /Brepro).
