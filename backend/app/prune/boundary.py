"""System-boundary pruning: traversal stops at well-known system processes."""

from app.model import Entity


def is_boundary(entity: Entity, boundary_processes: frozenset[str]) -> bool:
    """Tell whether traversal must not expand through this entity.

    Args:
        entity: Any graph entity.
        boundary_processes: Lower-cased executable names (e.g. 'explorer.exe').

    Returns:
        True for a process whose executable name is in the boundary list.
    """
    return entity.type == "process" and entity.label.lower() in boundary_processes
