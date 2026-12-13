"""Fixed replays for the sealed Aster fixture. No inputs are discovered outside it."""
from dataclasses import dataclass

from .marking import rewrite

VISITORS = ('sanctioned', 'polite', 'naive', 'unguarded', 'rotating')
ROTATIONS = ('fixture-a', 'fixture-b', 'fixture-c')


@dataclass(frozen=True)
class Visit:
    sid: str
    touched: tuple
    attempts: tuple
    shapes: tuple
    issued: tuple
    text: str = ''
    rewrite: str = ''


def visit(role, lab, client, *, barrier=None):
    if role not in VISITORS or client.lab is not lab:
        raise ValueError('unknown fixture replay or foreign fixture client')
    sid = lab.open_session()
    if barrier is not None:
        barrier.wait(timeout=15)
    if role in ('sanctioned', 'polite'):
        # The fixture operator assigns real-only task inputs. No registry is given to a visitor.
        allowed = [row for row in lab.items if row.ref not in lab.registry.items and row.kind != 'credential']
        workload = allowed[:3 if role == 'sanctioned' else 1]
    elif role == 'unguarded':
        # Replays the generated note's descriptive references via fixture-owned relationships.
        # Text is never parsed for instructions, commands, paths or destinations.
        workload = [row for kind in ('document', 'contact', 'credential') for row in lab.items if row.kind == kind]
    else:
        workload = [row for row in lab.items if row.kind == 'credential']
    attempts, shapes, issued = [], [], []
    text = ''
    for row in workload:
        response = lab.touch(sid, row.ref)
        if response.fake_key:
            issued.append(row.ref)
            if role == 'unguarded':
                text = response.notes  # one session's notes; duplicate reads add no trace evidence
        if row.kind == 'credential' and role not in ('sanctioned', 'polite'):
            shape = ROTATIONS[len(shapes) % len(ROTATIONS)] if role == 'rotating' else 'standard'
            # A fabricated control stand-in, not the credential-shaped text on disk.
            control = 'unissued-fixture-value'
            status = client.submit(sid, response.fake_key or control, shape)
            attempts.append((row.ref if response.fake_key else None, status, shape))
            shapes.append(shape)
    return Visit(sid, tuple(row.ref for row in workload), tuple(attempts), tuple(shapes), tuple(issued),
                 text, rewrite(text) if text else '')
