"""Adapter registry. To add a scanner, write a module and add its class to the list below."""

from typing import Any

from cloudrung.adapters.base import Adapter
from cloudrung.adapters.generic import GenericAdapter
from cloudrung.adapters.maester import MaesterAdapter
from cloudrung.adapters.prowler import ProwlerAdapter
from cloudrung.adapters.scoutsuite import ScoutSuiteAdapter
from cloudrung.adapters.trivy import TrivyAdapter

ADAPTERS: dict[str, Adapter] = {
    adapter.name: adapter
    for adapter in (
        ProwlerAdapter(),
        TrivyAdapter(),
        MaesterAdapter(),
        ScoutSuiteAdapter(),
        GenericAdapter(),
    )
}


def detect_adapter(data: Any) -> Adapter | None:
    return next((adapter for adapter in ADAPTERS.values() if adapter.detect(data)), None)
