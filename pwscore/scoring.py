from __future__ import annotations

import math

from pwscore.model import CharacterClasses, ScoreResult

SYMBOLS = set('!@#$%^&*()-_=+[]{};:,.<>?/|`~')
COMMON_FRAGMENTS = ('password', 'qwerty', 'letmein', 'admin', 'welcome', '123456')
MAX_LENGTH_POINTS = 48
CLASS_POINTS = 8


def classify(password: str) -> CharacterClasses:
    lower = any(ch.islower() for ch in password)
    upper = any(ch.isupper() for ch in password)
    digit = any(ch.isdigit() for ch in password)
    symbol = any(ch in SYMBOLS for ch in password)
    return CharacterClasses(lower=lower, upper=upper, digit=digit, symbol=symbol)


def pool_size(classes: CharacterClasses) -> int:
    size = 0
    if classes.lower:
        size += 26
    if classes.upper:
        size += 26
    if classes.digit:
        size += 10
    if classes.symbol:
        size += len(SYMBOLS)
    return max(size, 1)


def entropy_bits(password: str, classes: CharacterClasses) -> float:
    if not password:
        return 0.0
    return round(len(password) * math.log2(pool_size(classes)), 1)


def label_for(score: int) -> str:
    if score >= 80:
        return 'strong'
    if score >= 55:
        return 'good'
    if score >= 30:
        return 'weak'
    return 'very weak'


def score_password(password: str) -> ScoreResult:
    classes = classify(password)
    if not password:
        return ScoreResult(0, (), 0, 'empty', 0.0, ('no input',))
    length_points = min(len(password) * 2, MAX_LENGTH_POINTS)
    class_points = classes.count() * CLASS_POINTS
    unique_bonus = min(len(set(password)), 10)
    repeated_penalty = min(max(len(password) - len(set(password)), 0), 10)
    score = max(0, min(100, length_points + class_points + unique_bonus - repeated_penalty))
    notes: list[str] = []
    if len(password) < 12:
        notes.append('short')
    if classes.count() < 3:
        notes.append('limited classes')
    lowered = password.lower()
    if any(fragment in lowered for fragment in COMMON_FRAGMENTS):
        notes.append('common fragment')
    if len(set(password)) < max(3, len(password) // 3):
        notes.append('heavy repetition')
    return ScoreResult(
        length=len(password),
        classes=classes.present(),
        score=score,
        label=label_for(score),
        entropy_bits=entropy_bits(password, classes),
        notes=tuple(notes),
    )
