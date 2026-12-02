"""Transform registry and safe execution runner."""

from __future__ import annotations

import logging
import time
from typing import Callable, Dict, List, Optional

from graph_osint.models import EntityNode, GraphCase, TransformMeta, TransformResult

logger = logging.getLogger(__name__)

TransformHandler = Callable[[EntityNode, Optional[GraphCase], Dict], TransformResult]


class TransformRegistry:
    """Central registry of free OSINT and AI transforms."""

    def __init__(self) -> None:
        self._meta: Dict[str, TransformMeta] = {}
        self._handlers: Dict[str, TransformHandler] = {}

    def register(self, meta: TransformMeta, handler: TransformHandler) -> None:
        self._meta[meta.id] = meta
        self._handlers[meta.id] = handler

    def list_all(self) -> List[TransformMeta]:
        return sorted(self._meta.values(), key=lambda m: (m.category, m.name))

    def list_for_type(self, entity_type: str) -> List[TransformMeta]:
        return [
            m
            for m in self.list_all()
            if "*" in m.input_types or entity_type in m.input_types
        ]

    def get_meta(self, transform_id: str) -> Optional[TransformMeta]:
        return self._meta.get(transform_id)

    def run(
        self,
        transform_id: str,
        node: EntityNode,
        case: Optional[GraphCase] = None,
        options: Optional[Dict] = None,
    ) -> TransformResult:
        handler = self._handlers.get(transform_id)
        meta = self._meta.get(transform_id)
        if handler is None or meta is None:
            return TransformResult(
                transform_id=transform_id,
                source_node_id=node.id,
                error=f"Unknown transform '{transform_id}'",
            )

        if "*" not in meta.input_types and node.type not in meta.input_types:
            return TransformResult(
                transform_id=transform_id,
                source_node_id=node.id,
                error=f"Transform '{transform_id}' does not accept entity type '{node.type}'",
            )

        t0 = time.perf_counter()
        try:
            result = handler(node, case, dict(options or {}))
        except Exception as exc:
            logger.exception("Transform %s failed on %s", transform_id, node.id)
            result = TransformResult(
                transform_id=transform_id,
                source_node_id=node.id,
                error=str(exc),
            )
        result.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return result


_GLOBAL_REGISTRY = TransformRegistry()


def get_registry() -> TransformRegistry:
    return _GLOBAL_REGISTRY


def register_transform(
    *,
    id: str,
    name: str,
    description: str,
    category: str,
    input_types: List[str],
    output_types: List[str],
    requires_tor: bool = False,
    requires_llm: bool = False,
    is_free: bool = True,
):
    """Decorator to register a free OSINT transform function."""

    def _decorator(fn: TransformHandler) -> TransformHandler:
        meta = TransformMeta(
            id=id,
            name=name,
            description=description,
            category=category,
            input_types=input_types,
            output_types=output_types,
            requires_tor=requires_tor,
            requires_llm=requires_llm,
            is_free=is_free,
        )
        _GLOBAL_REGISTRY.register(meta, fn)
        return fn

    return _decorator
