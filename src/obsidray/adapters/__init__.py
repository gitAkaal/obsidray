"""Adapter registry. To add a scanner, write a module and add its class to the list below."""

from typing import Any

from obsidray.adapters.base import Adapter
from obsidray.adapters.checkov import CheckovAdapter
from obsidray.adapters.defender import DefenderAdapter
from obsidray.adapters.generic import GenericAdapter
from obsidray.adapters.kube_bench import KubeBenchAdapter
from obsidray.adapters.kubescape import KubescapeAdapter
from obsidray.adapters.maester import MaesterAdapter
from obsidray.adapters.prowler import ProwlerAdapter
from obsidray.adapters.scoutsuite import ScoutSuiteAdapter
from obsidray.adapters.securityhub import SecurityHubAdapter
from obsidray.adapters.trivy import TrivyAdapter

ADAPTERS: dict[str, Adapter] = {
    adapter.name: adapter
    for adapter in (
        ProwlerAdapter(),
        TrivyAdapter(),
        MaesterAdapter(),
        ScoutSuiteAdapter(),
        CheckovAdapter(),
        SecurityHubAdapter(),
        DefenderAdapter(),
        KubescapeAdapter(),
        KubeBenchAdapter(),
        GenericAdapter(),
    )
}


def detect_adapter(data: Any) -> Adapter | None:
    return next((adapter for adapter in ADAPTERS.values() if adapter.detect(data)), None)
