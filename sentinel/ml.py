"""P2 (léger) — extraction de features façon EMBER + scorer enfichable.

Objectif : poser l'interface pour un modèle ML (ONNX si onnxruntime est installé,
sinon un score heuristique pondéré). Aucune donnée ne quitte la machine.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from .heuristics import shannon_entropy

try:
    import onnxruntime  # type: ignore
    HAS_ONNX = True
except ImportError:
    onnxruntime = None
    HAS_ONNX = False


@dataclass
class Features:
    size: int = 0
    entropy: float = 0.0
    entropy_hist: list[float] = field(default_factory=list)
    printable_ratio: float = 0.0
    n_sections: int = 0
    max_section_entropy: float = 0.0
    n_imports: int = 0
    is_pe: bool = False
    score_heuristic: int = 0

    def vector(self) -> list[float]:
        return [self.size / 1e7, self.entropy / 8.0, self.printable_ratio,
                self.n_sections / 20.0, self.max_section_entropy / 8.0,
                self.n_imports / 200.0, 1.0 if self.is_pe else 0.0,
                self.score_heuristic / 200.0]


def extract_features(data: bytes, is_pe: bool, n_imports: int, n_sections: int,
                     max_section_entropy: float, heuristic_score: int) -> Features:
    ent = shannon_entropy(data[:1_000_000])
    printable = sum(1 for b in data[:65536] if 32 <= b < 127 or b in (9, 10, 13)) / min(len(data), 65536)
    # histogramme d'entropie par blocs de 256 octets (8 bins)
    hist = [0.0] * 8
    step = max(1, len(data) // 8)
    for i in range(8):
        hist[i] = shannon_entropy(data[i * step:(i + 1) * step]) / 8.0
    return Features(size=len(data), entropy=ent, entropy_hist=hist,
                    printable_ratio=printable, n_sections=n_sections,
                    max_section_entropy=max_section_entropy, n_imports=n_imports,
                    is_pe=is_pe, score_heuristic=heuristic_score)


class Scorer:
    """Scorer enfichable : ONNX si dispo, sinon poids logistiques (signatures/ml_model.json),
    sinon normalisation du score heuristique."""

    def __init__(self, config=None):
        config = config or {}
        self.model_path = config.get("ml_model_path", "")
        self.session = None
        if HAS_ONNX and self.model_path:
            try:
                self.session = onnxruntime.InferenceSession(self.model_path)
            except Exception:
                self.session = None
        self.weights = None
        self.bias = 0.0
        try:
            import json as _json
            from .paths import app_root
            p = app_root() / "signatures" / "ml_model.json"
            if p.exists():
                m = _json.loads(p.read_text(encoding="utf-8"))
                self.weights = m.get("weights")
                self.bias = float(m.get("bias", 0.0))
        except Exception:
            pass

    def score(self, feats: Features) -> float:
        """Score de malveillance 0..1."""
        if self.session:
            try:
                import numpy as np  # type: ignore
                inp = np.array([feats.vector()], dtype=np.float32)
                out = self.session.run(None, {self.session.get_inputs()[0].name: inp})
                return float(out[0].flatten()[0])
            except Exception:
                pass
        if self.weights:
            import math
            z = self.bias + sum(w * x for w, x in zip(self.weights, feats.vector()))
            return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))
        # fallback : normalisation du score heuristique
        return min(1.0, feats.score_heuristic / 150.0)
