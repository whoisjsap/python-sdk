"""Strict wire-shape helpers shared by operation decoders."""

from dataclasses import MISSING, fields, is_dataclass
from types import UnionType
from typing import (
    Any,
    TypeVar,
    Union,
    cast,
    get_args,
    get_origin,
    get_type_hints,
    is_typeddict,
)

T = TypeVar("T")


_HINTS: dict[type[Any], dict[str, Any]] = {}


def _hints(cls: type[Any]) -> dict[str, Any]:
    if cls not in _HINTS:
        _HINTS[cls] = get_type_hints(cls)
    return _HINTS[cls]


def object_value(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise ValueError("Expected an object")
    return value


def decode(cls: type[T], value: Any) -> T:
    obj = object_value(value)
    hints = _hints(cast(type[Any], cls))
    kwargs: dict[str, Any] = {}
    for f in fields(cast(Any, cls)):
        if f.name == "fields_present":
            kwargs[f.name] = frozenset(obj)
        elif f.name in obj:
            kwargs[f.name] = typed(hints[f.name], obj[f.name])
        elif f.default is MISSING and f.default_factory is MISSING:
            raise ValueError("Missing required field")
    return cls(**kwargs)


def typed(annotation: Any, value: Any) -> Any:
    if annotation is Any:
        return value
    origin = get_origin(annotation)
    args = get_args(annotation)
    if origin in (Union, UnionType):
        for candidate in args:
            try:
                return typed(candidate, value)
            except ValueError:
                pass
        raise ValueError("Invalid field type")
    if annotation is type(None):
        if value is not None:
            raise ValueError("Expected null")
        return None
    if origin is list:
        if not isinstance(value, list):
            raise ValueError("Expected a list")
        return [typed(args[0], item) for item in value]
    if origin is dict:
        return {key: typed(args[1], item) for key, item in object_value(value).items()}
    if is_typeddict(annotation):
        # Sparse DNS rows retain the supplied keys and original scalar types.
        hints = _hints(annotation)
        return {
            key: typed(hints[key], item)
            for key, item in object_value(value).items()
            if key in hints
        }
    if is_dataclass(annotation):
        return decode(cast(type[Any], annotation), value)
    if type(value) is not annotation:
        raise ValueError("Invalid field type")
    return value
