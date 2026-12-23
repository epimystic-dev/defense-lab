"""JSON without its soft spots: no duplicate keys, no NaN or Infinity, no deep nesting."""

from __future__ import annotations

import json
import math
from typing import Any, Iterable, List

from .types import InputError

MAX_DEPTH = 256


def loads(text: str) -> Any:
    try:
        value = json.loads(text, object_pairs_hook=_object, parse_constant=_constant,
                           parse_float=_float)
    except RecursionError:
        raise InputError("is nested too deeply")
    except json.JSONDecodeError as e:
        raise InputError("is not valid JSON at line %d" % e.lineno)
    except ValueError:                      # a whole number with too many digits
        raise InputError("is not valid JSON")
    _check_depth(value)
    return value


def _object(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise InputError('has the key "%s" twice in one object' % key[:40])
        out[key] = value
    return out


def _constant(name: str) -> Any:
    raise InputError("uses %s, which is not JSON" % name)


def _float(text: str) -> float:
    value = float(text)
    if math.isinf(value):                   # 1e999
        raise InputError("holds a number that is too large")
    return value


def _check_depth(value: Any) -> None:
    level = _containers([value])
    for _ in range(MAX_DEPTH):
        level = _containers(inner for outer in level for inner in (
            outer.values() if isinstance(outer, dict) else outer))
    if level:
        raise InputError("is nested too deeply")


def _containers(values: Iterable[Any]) -> List[Any]:
    return [v for v in values if isinstance(v, (dict, list))]
