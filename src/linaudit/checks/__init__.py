"""Registry of all available checks.

Each check is a module with NAME, DESCRIPTION and a run(ctx) function that
returns a list of Findings. To add a new check, write a module with those
three things and add it to ALL_CHECKS below. Nothing else needs to change.
"""

from __future__ import annotations

from types import ModuleType

from linaudit.checks import accounts, open_ports, ssh_config, suid, world_writable

ALL_CHECKS: list[ModuleType] = [
    world_writable,
    suid,
    ssh_config,
    open_ports,
    accounts,
]

CHECKS_BY_NAME: dict[str, ModuleType] = {check.NAME: check for check in ALL_CHECKS}
