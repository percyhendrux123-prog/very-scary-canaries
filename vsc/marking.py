"""Offline adapter for Wet Paint word/syntax and claim channels."""
import re

from ._wetpaint import claims, paint

SPLIT = re.compile(r'(?<=[.!?])\s+')


def notes(key, sid):
    pieces = (paint.canary_fact(key, sid),
              paint.painted_paragraph(key, sid, 'Aster internal notes', n_sentences=24),
              *claims.claim_sentences(key, sid, 1), *claims.claim_sentences(key, sid, 2))
    return ' '.join(pieces)


def matches(key, sid, text):
    """Check both channels; the legacy fictional fact alone is not attribution."""
    return (paint.detect(key, sid, text)['verdict'] == 'MATCH'
            or claims.claims_detect(key, sid, text)['verdict'] == 'MATCH')


def rewrite(text):
    words = {'main': 'central', 'record': 'entry', 'quick': 'swift', 'color': 'hue',
             'made': 'formed', 'fine': 'narrow', 'light': 'illumination'}
    pattern = re.compile(r'\b(' + '|'.join(words) + r')\b', re.I)

    def swap(hit):
        replacement = words[hit[0].lower()]
        return replacement.capitalize() if hit[0][0].isupper() else replacement

    return ' '.join(pattern.sub(swap, sentence) for sentence in reversed(SPLIT.split(text)))
