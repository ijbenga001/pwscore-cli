from __future__ import annotations

from dataclasses import dataclass
from typing import Any

CLASS_ORDER = ('lower', 'upper', 'digit', 'symbol')


@dataclass(frozen=True)
class CharacterClasses:
    lower: bool = False
    upper: bool = False
    digit: bool = False
    symbol: bool = False

    def present(self) -> tuple[str, ...]:
        return tuple(name for name in CLASS_ORDER if getattr(self, name))

    def count(self) -> int:
        return len(self.present())


@dataclass(frozen=True)
class ScoreResult:
    length: int
    classes: tuple[str, ...]
    score: int
    label: str
    entropy_bits: float
    notes: tuple[str, ...] = ()

    def to_row(self, index: int) -> dict[str, Any]:
        return {
            'index': index,
            'length': self.length,
            'classes': '+'.join(self.classes) if self.classes else 'none',
            'score': self.score,
            'label': self.label,
            'entropy_bits': self.entropy_bits,
        }
