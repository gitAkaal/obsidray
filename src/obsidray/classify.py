"""Fill in what scanners leave out: area, effort, exposure, environment and a stable ID."""

import hashlib
import re
from collections.abc import Iterable
from typing import Any

from obsidray.models import Area, Environment, Exposure, Finding, Platform
from obsidray.redact import safe_text
from obsidray.resources import CheckMapping, Overrides

ID_FIELDS = ("source", "platform", "account", "region", "check_id", "resource_id", "description")


def normalise(text: str) -> str:
    """Lower-case words separated by single spaces, so `s3_bucket-MFA` matches `mfa`."""
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def word_pattern(words: Iterable[str]) -> re.Pattern[str]:
    """Match any of the words or phrases (with an optional plural s) in normalised text."""
    options = "|".join(re.escape(normalise(word)) for word in words)
    return re.compile(rf"\b(?:{options})s?\b")


class Classifier:
    def __init__(self, mapping: CheckMapping, overrides: Overrides) -> None:
        self._mapping = mapping
        self._overrides = overrides
        self._services = {
            service: area for area, names in mapping.service_areas.items() for service in names
        }
        self._area_rules = [(word_pattern(r.words), r.area) for r in mapping.keyword_areas]
        self._effort_rules = [(word_pattern(r.words), r.hours) for r in mapping.effort_rules]
        self._internet = word_pattern(mapping.internet_words)
        self._environments = [
            (word_pattern(words), env) for env, words in mapping.environment_words.items()
        ]

    def build(self, fields: dict[str, Any], service: str = "", context: str = "") -> Finding:
        """Make a Finding. Values the adapter already knows are kept, except user overrides.

        `service` is the scanner's own service name; `context` is text such as labels or
        namespaces that may name the environment.
        """
        # `type` rather than `isinstance`: enum members are strings too, and must stay enums.
        fields = {k: safe_text(v) if type(v) is str else v for k, v in fields.items()}
        if tags := fields.get("control_tags"):
            fields["control_tags"] = tuple(safe_text(str(tag)) for tag in tags)
        check_id = fields["check_id"]
        text = normalise(f"{check_id} {fields['title']}")
        area = Area(
            self._overrides.areas.get(check_id)
            or fields.get("area")
            or self._area(fields["platform"], service, text)
        )
        filled = {
            "exposure": Exposure.INTERNET if self._internet.search(text) else Exposure.UNKNOWN,
            "environment": self._environment(f"{fields.get('account', '')} {context}"),
            "effort_hours": self._effort(text, area),
            **fields,
            "area": area,
        }
        if check_id in self._overrides.effort_hours:
            filled["effort_hours"] = self._overrides.effort_hours[check_id]
        identity = "\x1f".join(str(filled.get(name, "")) for name in ID_FIELDS)
        filled["id"] = hashlib.sha256(identity.encode()).hexdigest()[:16]
        return Finding(**filled)

    def _area(self, platform: Platform, service: str, text: str) -> Area:
        if platform in self._mapping.platform_areas:
            return self._mapping.platform_areas[platform]
        if normalise(service) in self._services:
            return self._services[normalise(service)]
        matches = (area for pattern, area in self._area_rules if pattern.search(text))
        return next(matches, self._mapping.fallback_area)

    def _effort(self, text: str, area: Area) -> float:
        matches = (hours for pattern, hours in self._effort_rules if pattern.search(text))
        return next(matches, self._mapping.areas[area].effort_hours)

    def _environment(self, context: str) -> Environment:
        text = normalise(context)
        matches = (env for pattern, env in self._environments if pattern.search(text))
        return next(matches, Environment.UNKNOWN)
