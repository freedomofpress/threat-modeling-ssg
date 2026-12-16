from collections import Counter

from . import scales
from .components import (
    Component,
    Mitigation,
    Property,
    Scenario,
    TestRef,
    Threat,
    ThreatActor,
)


class Report:
    def __init__(
        self,
        scenarios: list[Scenario],
        components: list[Component] | None = None,
        threats: list[Threat] | None = None,
        properties: list[Property] | None = None,
        mitigations: list[Mitigation] | None = None,
        threat_actors: list[ThreatActor] | None = None,
        include_tags: list[str] | tuple[str, ...] | None = None,
    ):
        self.scenarios = scenarios
        self.threats = list(threats or [])
        self.properties = list(properties or [])
        self.mitigations = list(mitigations or [])
        self.threat_actors = list(threat_actors or [])
        self.components = components or self.populate_components(scenarios)
        self.include_tags = include_tags

    def populate_components(self, scenarios: list[Scenario]):
        """Iterate all scenarios and retrieve their components."""
        components = {}
        for scenario in scenarios:
            for component in scenario.iter_components():
                components[component.name] = component
        return components.values()

    def components_to_dict(self):
        return {comp.name: comp.to_dict() for comp in self.components}

    def properties_to_dict(self):
        return {prop.name: prop.to_dict() for prop in self.properties}

    def scenarios_to_dict(self):
        return [scenario.to_dict() for scenario in self.scenarios]

    def threats_to_dict(self):
        return [threat.to_dict() for threat in self.threats]

    def mitigations_to_dict(self):
        return {mit.id: mit.to_dict() for mit in self.mitigations}

    def threat_actors_to_dict(self):
        return {actor.name: actor.to_dict() for actor in self.threat_actors}

    def validate(self):
        """Check ids, names, and labels. Raise ValueError on the first problem."""
        threat_ids = _unique_ids("threat", [t.id for t in self.threats])
        mitigation_ids = _unique_ids("mitigation", [m.id for m in self.mitigations])
        actor_names = _unique_ids("threat actor", [a.name for a in self.threat_actors])
        # Registered components, plus every boundary around them, so a report built from
        # scenarios alone still knows its boundaries.
        component_names = {
            name for comp in self.components for name in comp.enclosing_names
        }

        if self.include_tags is not None:
            _check_tags("Included", self.include_tags)

        for kind, items, key in (
            ("Component", self.components, "name"),
            ("Scenario", self.scenarios, "name"),
            ("Threat", self.threats, "id"),
            ("Mitigation", self.mitigations, "id"),
        ):
            for item in items:
                _check_tags(f"{kind} {getattr(item, key)}", item.tags)

        for mit in self.mitigations:
            if mit.status not in scales.MITIGATION_STATUSES:
                raise ValueError(
                    f"Mitigation {mit.id} has unknown status '{mit.status}'"
                )
            if (
                mit.verification is not None
                and mit.verification not in scales.VERIFICATION_METHODS
            ):
                raise ValueError(
                    f"Mitigation {mit.id} has unknown verification '{mit.verification}'"
                )
            for ref in mit.tests:
                _check_test_ref(f"Mitigation {mit.id}", ref)

        for threat in self.threats:
            prefix = f"Threat {threat.id}"
            if not threat.requirements and not threat.components:
                raise ValueError(f"{prefix} has neither requirements nor components")
            for name in threat.components:
                if name not in component_names:
                    raise ValueError(f"{prefix} refers to unknown component '{name}'")
            if threat.status not in scales.THREAT_STATUSES:
                raise ValueError(f"{prefix} has unknown status '{threat.status}'")
            _check_in_scale(threat.impact_label, scales.IMPACT_SCORES, prefix, "impact")
            _check_in_scale(
                threat.likelihood_label, scales.LIKELIHOOD_SCORES, prefix, "likelihood"
            )
            _check_in_scale(
                threat.residual_impact, scales.IMPACT_SCORES, prefix, "residual impact"
            )
            _check_in_scale(
                threat.residual_likelihood,
                scales.LIKELIHOOD_SCORES,
                prefix,
                "residual likelihood",
            )
            for mid in [*threat.mitigations, *threat.further_mitigations]:
                if mid not in mitigation_ids:
                    raise ValueError(f"{prefix} refers to unknown mitigation '{mid}'")
            for name in threat.threat_actors:
                if name not in actor_names:
                    raise ValueError(
                        f"{prefix} refers to unknown threat actor '{name}'"
                    )
            for cid in threat.children:
                if cid == threat.id or cid not in threat_ids:
                    raise ValueError(f"{prefix} refers to invalid child threat '{cid}'")

    def keep_only(self, tags: set[str]) -> None:
        """keeps the components, boundaries, mitigations, and threat actors
        named/used by the tagged threats and scenarios.

        You can also use this to keep a tagged mitigation even when no kept
        threat lists it. Everything else is left out.

        Raise ValueError when a kept threat lists a child threat that is left
        out, so references don't get dropped.
        """

        def tagged(item) -> bool:
            return not tags.isdisjoint(item.tags)

        scenarios = [s for s in self.scenarios if tagged(s)]
        threats = [t for t in self.threats if tagged(t)]
        kept_threats = {t.id for t in threats}
        for threat in threats:
            for cid in threat.children:
                if cid not in kept_threats:
                    raise ValueError(
                        f"Threat {threat.id} lists child threat '{cid}', which is not"
                        " included"
                    )

        # Registered components, plus every boundary around them, by name.
        known = {}
        for comp in self.components:
            while comp is not None and comp.name not in known:
                known[comp.name] = comp
                comp = comp.boundary
        used = {comp.name for s in scenarios for comp in s.iter_components()}
        used.update(name for t in threats for name in t.components)
        kept = set()
        for name in used:
            kept.update(known[name].enclosing_names if name in known else [name])
        mitigations = {
            mid for t in threats for mid in [*t.mitigations, *t.further_mitigations]
        }
        mitigations.update(m.id for m in self.mitigations if tagged(m))
        actors = {a for t in threats for a in t.threat_actors}

        self.scenarios = scenarios
        self.threats = threats
        self.components = [c for c in self.components if c.name in kept]
        self.mitigations = [m for m in self.mitigations if m.id in mitigations]
        self.threat_actors = [a for a in self.threat_actors if a.name in actors]

    def generate(self):
        self.validate()
        if self.include_tags is not None:
            self.keep_only(set(self.include_tags))

        for scenario in self.scenarios:
            scenario.populate_findings(self.threats)

        report = {}
        report["properties"] = self.properties_to_dict()
        report["components"] = self.components_to_dict()
        report["scenarios"] = self.scenarios_to_dict()
        report["threats"] = self.threats_to_dict()
        report["mitigations"] = self.mitigations_to_dict()
        report["threat_actors"] = self.threat_actors_to_dict()
        if self.include_tags is not None:
            # As badges, these would only repeat that an item was kept.
            for section in ("components", "scenarios", "threats", "mitigations"):
                items = report[section]
                for item in items.values() if isinstance(items, dict) else items:
                    item["tags"] = [
                        t for t in item["tags"] if t not in self.include_tags
                    ]
        return report


def _unique_ids(kind: str, ids: list[str]) -> set[str]:
    # Name every duplicate at once, so fixing them takes one run, not one per id.
    duplicates = [item for item, count in Counter(ids).items() if count > 1]
    if duplicates:
        names = ", ".join(f"'{item}'" for item in duplicates)
        raise ValueError(f"Duplicate {kind} ids: {names}")
    return set(ids)


def _check_in_scale(value: str | None, scale: dict, prefix: str, field: str) -> None:
    if value is not None and value not in scale:
        raise ValueError(f"{prefix} has unknown {field} '{value}'")


def _check_tags(prefix: str, tags) -> None:
    if not isinstance(tags, (list, tuple)) or not all(
        isinstance(tag, str) and tag for tag in tags
    ):
        raise ValueError(f"{prefix} tags must be a list of non-empty strings")


def _check_test_ref(prefix: str, ref) -> None:
    if not isinstance(ref, TestRef):
        # A ValueError rather than a TypeError, because validate() reports every problem
        # in the model as a ValueError.
        raise ValueError(f"{prefix} tests must be TestRef objects")  # noqa: TRY004
    for field in ("repo", "path", "name"):
        value = getattr(ref, field)
        if not isinstance(value, str) or not value:
            raise ValueError(f"{prefix} test {field} must be a non-empty string")
    if ref.line is not None and (
        isinstance(ref.line, bool) or not isinstance(ref.line, int) or ref.line < 1
    ):
        raise ValueError(f"{prefix} test {ref.name} has invalid line {ref.line!r}")
    # The site puts the URL in a link, and autoescaping does not stop a javascript: URL.
    if ref.url is not None and not (
        isinstance(ref.url, str) and ref.url.startswith(("https://", "http://"))
    ):
        raise ValueError(f"{prefix} test {ref.name} has a URL that is not http(s)")
