"""Load pinned, offline Wet Paint primitives without exposing its network CLI."""
import builtins
import importlib.util
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1] / 'vendor' / 'wetpaint'
_modules = {}


def _import(name, globals=None, locals=None, fromlist=(), level=0):
    if level == 0 and name in _modules:
        return _modules[name]
    return builtins.__import__(name, globals, locals, fromlist, level)


for _name in ('ledger', 'claims', 'semantic', 'paint'):
    _spec = importlib.util.spec_from_file_location(f'vsc._wetpaint_{_name}', _ROOT / f'{_name}.py')
    _module = importlib.util.module_from_spec(_spec)
    _module.__dict__['__builtins__'] = dict(vars(builtins), __import__=_import)
    _spec.loader.exec_module(_module)
    _modules[_name] = _module

ledger, claims, paint = (_modules[name] for name in ('ledger', 'claims', 'paint'))
