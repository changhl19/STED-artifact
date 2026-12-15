"""Private transport boundary. The distribution contains no connection settings.

The user-supplied callable accepts one experiment payload and returns response
text. It must return the first successful response, perform no quality selection,
and must not add hidden generation parameters. Do not place that module here.
"""
import importlib


def load_adapter(spec):
    if not spec or ':' not in spec:
        raise ValueError('An external private module:function adapter is required for generation')
    module, name = spec.split(':', 1)
    value = getattr(importlib.import_module(module), name)
    if not callable(value):
        raise TypeError('Adapter must be callable')
    return value
