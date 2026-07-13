"""Password strength scoring package."""
from pwscore.model import CharacterClasses, ScoreResult
from pwscore.scoring import classify, score_password

__all__ = ['CharacterClasses', 'ScoreResult', 'classify', 'score_password']
__version__ = '0.1.0'
