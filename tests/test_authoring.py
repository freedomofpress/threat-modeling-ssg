"""Tests for the model code: the Ratm builders, Threat, Mitigation, and Report."""

import inspect
import json

import pytest

from ratm import (
    CAPECInfo,
    Mitigation,
    Ratm,
    Report,
    Scenario,
    TestRef,
    Threat,
    ThreatActor,
)
from ratm.ssg.models import ThreatModel, _token_props


@pytest.fixture()
def tm() -> Ratm:
    tm = Ratm(load_capec_info=False)
    tm.define_properties(
        "reads_input",
        "sanitizes_input",
        ("loads_resources", "Loads resources", (), tuple),
        ("verifies_resources", "Verifies resources", (), tuple),
    )
    tm.Mitigation("M-SANITIZE", title="Sanitize input")
    tm.Mitigation(
        "M-VERIFY",
        title="Verify resources",
        tests=[{"repo": "org/app", "path": "tests/test_deps.py", "name": "test_d"}],
        status="proposed",
    )
    tm.Mitigation("M-DOCS", title="Document the risk", status="optional")
    tm.ThreatActor("Nation state", description="Well-resourced adversary")
    tm.ThreatActor("Any")
    return tm


def make_scenario(tm: Ratm) -> Scenario:
    a = tm.Component(name="A", reads_input=True, sanitizes_input=True)
    b = tm.Component(name="B", reads_input=True)
    scenario = Scenario(name="S1")
    scenario.Dataflow(name="A to B", source=a, sink=b)
    return scenario


# -- Mitigation and ThreatActor entities


def test_mitigation_to_dict_and_has_test() -> None:
    mit = Mitigation("M1", title="T", source=("model.py", 3))
    assert mit.has_test is False
    assert mit.to_dict() == {
        "id": "M1",
        "title": "T",
        "description": "",
        "status": "implemented",
        "verification": None,
        "tests": [],
        "source": {"file": "model.py", "line": 3},
        "tags": [],
    }
    assert Mitigation("M2", title="T", tests=[REF]).has_test is True


REF = {
    "repo": "org/app",
    "path": "tests/test_x.py",
    "name": "test_x",
    "line": 4,
    "url": "https://example.com/org/app/blob/abc/tests/test_x.py#L4",
}


def test_mitigation_test_refs_and_verification() -> None:
    mit = Mitigation(
        "M1",
        title="T",
        verification="test",
        tests=[TestRef(**REF), {**REF, "name": "test_y", "line": None, "url": None}],
    )
    # Dicts, as loaded from a scan file, become TestRef objects.
    assert all(isinstance(ref, TestRef) for ref in mit.tests)
    assert mit.has_test is True
    data = mit.to_dict()
    assert data["verification"] == "test"
    assert data["tests"] == [
        REF,
        {**REF, "name": "test_y", "line": None, "url": None},
    ]


def test_test_refs_added_after_registration_reach_the_report(tm: Ratm) -> None:
    """A model can register mitigations first and attach scan results later."""
    tm.mitigations["M-SANITIZE"].tests.append(TestRef(**REF))
    report = tm.Report([make_scenario(tm)]).generate()
    assert report["mitigations"]["M-SANITIZE"]["tests"] == [REF]


def test_threat_actor_to_dict() -> None:
    assert ThreatActor("Any", source=("model.py", 7)).to_dict() == {
        "name": "Any",
        "description": "",
        "source": {"file": "model.py", "line": 7},
    }
    assert ThreatActor("Troll", description="Bored").to_dict()["description"] == "Bored"


def test_ratm_rejects_duplicate_ids(tm: Ratm) -> None:
    tm.Threat("T1", requirements=["reads_input"])
    with pytest.raises(ValueError, match="T1"):
        tm.Threat("T1", requirements=["reads_input"])
    with pytest.raises(ValueError, match="M-DOCS"):
        tm.Mitigation("M-DOCS", title="again")
    with pytest.raises(ValueError, match="Any"):
        tm.ThreatActor("Any")


# -- Threat


def test_threat_matches_ignores_mitigations(tm: Ratm) -> None:
    """Only the requirements decide whether a threat applies."""
    threat = tm.Threat("T1", requirements=["reads_input"], mitigations=["M-SANITIZE"])
    a = tm.Component(name="A", reads_input=True, sanitizes_input=True)
    assert threat.matches(a) is True


def test_threat_labels_and_scores() -> None:
    threat = Threat("T1", requirements=["x"], impact="High", likelihood="Low")
    assert threat.impact_label == "High"
    assert threat.likelihood_label == "Low"
    assert threat.risk_score == 6
    # Residual values default to the base ones.
    assert threat.residual_impact_label == "High"
    assert threat.residual_likelihood_label == "Low"
    assert threat.residual_risk_score == 6
    threat.residual_likelihood = "Very Low"
    assert threat.residual_risk_score == 3


def test_threat_falls_back_to_capec_info() -> None:
    threat = Threat(
        "CAPEC-1",
        requirements=["x"],
        capec_info=CAPECInfo(
            description="d", severity="Very High", likelihood="Medium"
        ),
    )
    assert threat.impact_label == "High"
    assert threat.likelihood_label == "Medium"
    assert threat.risk_score == 9
    assert Threat("T2", requirements=["x"]).risk_score is None


def test_threat_to_dict_shape() -> None:
    threat = Threat(
        "T1",
        requirements=["reads_input"],
        mitigations=["M-SANITIZE"],
        capec_info=CAPECInfo(
            description="Bad input", severity="Medium", likelihood="Low"
        ),
        status="partially mitigated",
        impact="High",
        residual_impact="Medium",
        residual_risk="Some input paths remain unsanitized",
        further_mitigations=["M-VERIFY"],
        children=["T2"],
        threat_actors=["Any"],
        comment="c",
    )
    data = threat.to_dict()
    assert data["SID"] == "T1"
    assert data["status"] == "partially mitigated"
    assert data["impact"] == "High"
    assert data["severity"] == "Medium"  # the original CAPEC severity is still included
    assert data["likelihood"] == "Low"
    assert data["residual_impact"] == "Medium"
    assert data["residual_likelihood"] == "Low"
    assert data["residual_risk"] == "Some input paths remain unsanitized"
    assert data["children"] == ["T2"]
    assert data["threat_actors"] == ["Any"]
    assert data["mapping"] == {
        "requirements": ["reads_input"],
        "mitigations": ["M-SANITIZE"],
        "further_mitigations": ["M-VERIFY"],
        "components": [],
    }


# -- Report


def test_report_emits_entities_and_all_findings(tm: Ratm) -> None:
    tm.Threat(
        "T1",
        requirements=["reads_input"],
        mitigations=["M-SANITIZE"],
        status="mitigated",
        impact="Low",
        likelihood="Low",
        threat_actors=["Any"],
    )
    scenario = make_scenario(tm)
    report = tm.Report([scenario]).generate()
    assert set(report) == {
        "properties",
        "components",
        "scenarios",
        "threats",
        "mitigations",
        "threat_actors",
    }
    assert report["mitigations"]["M-VERIFY"]["tests"][0]["path"] == (
        "tests/test_deps.py"
    )
    assert report["threat_actors"]["Nation state"]["description"] == (
        "Well-resourced adversary"
    )
    targets = sorted(f["target"] for f in report["scenarios"][0]["findings"])
    # Component A has sanitizes_input, but the threat is still reported for it, because
    # mitigations don't remove findings.
    assert targets == ["A", "B"]


def test_report_without_entities_still_generates() -> None:
    a = Threat("T1", requirements=["x"])
    scenario = Scenario(name="S1", dataflows=[])
    report = Report([scenario], threats=[a]).generate()
    assert report["mitigations"] == {}
    assert report["threat_actors"] == {}


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"mitigations": ["NOPE"]}, "T1.*mitigation.*NOPE"),
        ({"further_mitigations": ["NOPE"]}, "T1.*mitigation.*NOPE"),
        ({"threat_actors": ["Nobody"]}, "T1.*actor.*Nobody"),
        ({"children": ["T-MISSING"]}, "T1.*child.*T-MISSING"),
        ({"children": ["T1"]}, "T1.*child.*T1"),
        ({"status": "fixed"}, "T1.*status.*fixed"),
        ({"impact": "Critical"}, "T1.*impact.*Critical"),
        ({"likelihood": "Unlikely"}, "T1.*likelihood.*Unlikely"),
        ({"residual_impact": "None"}, "T1.*residual impact.*None"),
        ({"residual_likelihood": "Rare"}, "T1.*residual likelihood.*Rare"),
    ],
)
def test_report_validates_threats(tm: Ratm, kwargs, message) -> None:
    tm.Threat("T1", requirements=["reads_input"], **kwargs)
    scenario = make_scenario(tm)
    with pytest.raises(ValueError, match=message):
        tm.Report([scenario]).generate()


def test_report_validates_mitigation_status(tm: Ratm) -> None:
    tm.Mitigation("M-BAD", title="Bad", status="done")
    with pytest.raises(ValueError, match="M-BAD.*status.*done"):
        tm.Report([make_scenario(tm)]).generate()


def test_report_validates_verification(tm: Ratm) -> None:
    scenario = make_scenario(tm)
    for method in ("test", "inspection", "analysis", "demonstration", None):
        tm.mitigations["M-DOCS"].verification = method
        tm.Report([scenario]).generate()
    tm.Mitigation("M-BAD", title="Bad", verification="tested")
    with pytest.raises(ValueError, match="M-BAD.*verification.*tested"):
        tm.Report([scenario]).generate()


@pytest.mark.parametrize(
    ("ref", "message"),
    [
        (REF, None),
        ({**REF, "line": None, "url": None}, None),
        ({**REF, "url": "http://example.com/t.py"}, None),
        ({**REF, "repo": ""}, "test repo must be a non-empty string"),
        ({**REF, "path": None}, "test path must be a non-empty string"),
        ({**REF, "name": ""}, "test name must be a non-empty string"),
        ({**REF, "line": "4"}, "test test_x has invalid line '4'"),
        ({**REF, "line": 0}, "test test_x has invalid line 0"),
        ({**REF, "line": True}, "test test_x has invalid line True"),
        ({**REF, "url": "javascript:alert(1)"}, "test test_x has a URL that is not"),
        ({**REF, "url": "example.com/t.py"}, "test test_x has a URL that is not"),
        ("tests/test_x.py", "tests must be TestRef objects"),
    ],
)
def test_report_validates_test_refs(tm: Ratm, ref, message) -> None:
    tm.mitigations["M-DOCS"].tests = [TestRef(**ref) if isinstance(ref, dict) else ref]
    if message is None:
        tm.Report([make_scenario(tm)]).generate()
    else:
        with pytest.raises(ValueError, match=f"M-DOCS {message}"):
            tm.Report([make_scenario(tm)]).generate()


def test_report_validates_duplicate_threat_ids() -> None:
    threats = [
        Threat(tid, requirements=["x"]) for tid in ("T1", "T2", "T1", "T3", "T2")
    ]
    with pytest.raises(ValueError, match="Duplicate threat ids: 'T1', 'T2'$"):
        Report([Scenario(name="S1", dataflows=[])], threats=threats).generate()


def test_report_accepts_unknown_labels_when_none(tm: Ratm) -> None:
    tm.Threat("T1", requirements=["reads_input"])
    report = tm.Report([make_scenario(tm)]).generate()
    threat = report["threats"][0]
    assert threat["impact"] == ""
    assert threat["likelihood"] == ""
    assert threat["status"] == "unmanaged"


def test_capec_likelihood_off_the_scale_is_unknown(tm: Ratm) -> None:
    """CAPEC allows "Unknown" likelihood, which must not fail the author's build."""
    tm.Threat(
        "CAPEC-9",
        requirements=["reads_input"],
        capec_info=CAPECInfo(description="d", severity="High", likelihood="Unknown"),
    )
    threat = tm.Report([make_scenario(tm)]).generate()["threats"][0]
    assert threat["impact"] == "High"
    assert threat["likelihood"] == ""


# -- Source locations


def test_builders_record_repo_relative_source(tm: Ratm) -> None:
    line = inspect.currentframe().f_lineno + 1
    threat = tm.Threat("T-SRC", requirements=["reads_input"])
    assert threat.source == ("tests/test_authoring.py", line)
    line = inspect.currentframe().f_lineno + 1
    comp = tm.Component(name="C-SRC", reads_input=True)
    assert comp.source == ("tests/test_authoring.py", line)
    # The fixture registers these, so their source is this file.
    assert tm.mitigations["M-DOCS"].source[0] == "tests/test_authoring.py"
    assert tm.threat_actors["Any"].source[0] == "tests/test_authoring.py"


def test_source_is_the_model_code_that_called_a_helper(tm: Ratm) -> None:
    def register(model):
        return model.Threat("T-HELPER", requirements=["reads_input"])

    threat = register(tm)
    # The source is the call inside the helper, not a line inside ratm.
    assert threat.source[0] == "tests/test_authoring.py"
    assert threat.source[1] == register.__code__.co_firstlineno + 1


# -- "Any of" requirements


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("reads_input | sanitizes_input", True),
        ("sanitizes_input | reads_input", True),
        ("sanitizes_input | is_exposed", False),
        ("sanitizes_input|reads_input", True),
        ("loads_resources.images | loads_resources.deps", True),
        ("loads_resources.images | verifies_resources.images", False),
        ("!reads_input | is_exposed", False),
        ("!sanitizes_input | is_exposed", True),
        ("reads_input == is_exposed | reads_input", True),
    ],
)
def test_any_of_requirements(token, expected) -> None:
    tm = Ratm(load_capec_info=False)
    tm.define_properties(
        "reads_input",
        "sanitizes_input",
        "is_exposed",
        ("loads_resources", "Loads resources", (), tuple),
        ("verifies_resources", "Verifies resources", (), tuple),
    )
    comp = tm.Component(name="C", reads_input=True, loads_resources=("deps",))
    assert bool(comp.matches(token)) is expected


def test_any_of_threat_applies_to_either_component() -> None:
    tm = Ratm(load_capec_info=False)
    tm.define_properties(("element_ids", "Legacy ids", (), tuple))
    tm.Threat("T1", requirements=["element_ids.DFD1 | element_ids.DFD2"])
    a = tm.Component(name="A", element_ids=("DFD1",))
    b = tm.Component(name="B", element_ids=("DFD2",))
    c = tm.Component(name="C", element_ids=("DFD3",))
    scenario = Scenario(name="S")
    scenario.Dataflow(name="A to B", source=a, sink=b)
    scenario.Dataflow(name="B to C", source=b, sink=c)
    report = tm.Report([scenario]).generate()
    targets = sorted(f["target"] for f in report["scenarios"][0]["findings"])
    assert targets == ["A", "B"]
    assert _token_props("element_ids.DFD1 | !other") == ["element_ids", "other"]


# -- Threats that name their components


@pytest.fixture()
def nested() -> Ratm:
    """A component inside an inner boundary inside an outer boundary, plus a component
    outside both."""
    tm = Ratm(load_capec_info=False)
    tm.define_properties("reads_input")
    outer = tm.Boundary(name="Outer")
    inner = tm.Boundary(name="Inner", boundary=outer)
    tm.Component(name="Deep", boundary=inner)
    tm.Component(name="Shallow", boundary=outer)
    tm.Component(name="Elsewhere", reads_input=True)
    return tm


def findings_for(tm: Ratm, threat_id: str) -> list[str]:
    scenario = Scenario(name="S")
    comps = tm.components
    scenario.Dataflow(name="f1", source=comps["Deep"], sink=comps["Shallow"])
    scenario.Dataflow(name="f2", source=comps["Shallow"], sink=comps["Elsewhere"])
    report = tm.Report([scenario]).generate()
    return sorted(
        f["target"]
        for f in report["scenarios"][0]["findings"]
        if f["threat_id"] == threat_id
    )


def test_threat_applies_to_listed_component(nested: Ratm) -> None:
    nested.Threat("T1", components=["Shallow"])
    assert findings_for(nested, "T1") == ["Shallow"]


def test_listed_boundary_covers_nested_components(nested: Ratm) -> None:
    nested.Threat("T-OUTER", components=["Outer"])
    nested.Threat("T-INNER", components=["Inner"])
    assert findings_for(nested, "T-OUTER") == ["Deep", "Shallow"]
    assert findings_for(nested, "T-INNER") == ["Deep"]


def test_listed_components_and_requirements_combine(nested: Ratm) -> None:
    nested.Threat("T1", requirements=["reads_input"], components=["Deep"])
    assert findings_for(nested, "T1") == ["Deep", "Elsewhere"]


def test_report_rejects_unknown_component_name(nested: Ratm) -> None:
    nested.Threat("T1", components=["Nowhere"])
    with pytest.raises(ValueError, match="T1.*component.*Nowhere"):
        findings_for(nested, "T1")


def test_report_rejects_threat_with_nothing_to_match(nested: Ratm) -> None:
    nested.Threat("T1")
    with pytest.raises(ValueError, match="T1.*neither requirements nor components"):
        findings_for(nested, "T1")


def test_bare_report_accepts_boundary_names(nested: Ratm) -> None:
    """Without registered components, names come from the scenario and its boundaries."""
    threat = Threat("T1", components=["Outer"])
    scenario = Scenario(name="S")
    scenario.Dataflow(
        name="f", source=nested.components["Deep"], sink=nested.components["Elsewhere"]
    )
    report = Report([scenario], threats=[threat]).generate()
    assert [f["target"] for f in report["scenarios"][0]["findings"]] == ["Deep"]


# -- Tags


def test_tags_are_emitted(tm: Ratm) -> None:
    old = tm.Boundary(name="Old area", tags=["Legacy"])
    a = tm.Component(name="A", boundary=old, reads_input=True, tags=["Legacy"])
    who = tm.Actor(name="Who")
    scenario = Scenario(name="S1", tags=["Legacy"])
    scenario.Dataflow(name="Who to A", source=who, sink=a)
    tm.Mitigation("M-OLD", title="Old control", tags=["Legacy"])
    tm.Threat("T1", requirements=["reads_input"], tags=["Legacy"])
    report = tm.Report([scenario]).generate()
    assert report["components"]["A"]["tags"] == ["Legacy"]
    assert report["components"]["Old area"]["tags"] == ["Legacy"]
    assert report["components"]["Who"]["tags"] == []
    assert report["scenarios"][0]["tags"] == ["Legacy"]
    assert report["mitigations"]["M-OLD"]["tags"] == ["Legacy"]
    assert report["threats"][0]["tags"] == ["Legacy"]


def test_report_rejects_a_string_as_tags(tm: Ratm) -> None:
    # A bare string would otherwise become one tag per character.
    tm.Threat("T1", requirements=["reads_input"], tags="Legacy")
    with pytest.raises(ValueError, match="T1.*tags"):
        tm.Report([make_scenario(tm)]).generate()


def test_scenario_without_description_loads_on_the_site(tm: Ratm) -> None:
    tm.Threat("T1", requirements=["reads_input"])
    report = tm.Report([make_scenario(tm)]).generate()
    assert report["scenarios"][0]["description"] == ""
    ThreatModel.model_validate(json.loads(json.dumps(report)))


# -- Included tags


def split_model() -> tuple[Ratm, list[Scenario]]:
    """A model where only some threats and scenarios are tagged Public."""
    tm = Ratm(load_capec_info=False)
    tm.ThreatActor("Nation state")
    tm.ThreatActor("Insider")
    area = tm.Boundary(name="Server area")
    release = tm.Boundary(name="Release infrastructure")
    server = tm.Component(name="Server", boundary=area)
    mirror = tm.Component(name="Mirror")
    key = tm.Component(name="Signing key", boundary=release)
    builder = tm.Component(name="Build machine")
    tm.Component(name="Unused")

    updates = Scenario(name="Updates", tags=["Public", "Legacy"])
    updates.Dataflow(name="Install", source=mirror, sink=server)
    publishing = Scenario(name="Release publishing")
    publishing.Dataflow(name="Sign", source=builder, sink=key)
    publishing.Dataflow(name="Publish", source=key, sink=mirror)

    tm.Mitigation("M-SHARED", title="Shared")
    tm.Mitigation(
        "M-KEPT",
        title="Kept",
        tests=[TestRef(repo="org/app", path="tests/test_a.py", name="test_a")],
    )
    tm.Mitigation("M-SECRET", title="Only for the untagged threat")
    tm.Mitigation("M-UNUSED", title="Listed by nothing")
    tm.Mitigation("M-TAGGED", title="Listed by nothing, but tagged", tags=["Public"])
    tm.Threat(
        "T-KEPT",
        components=["Server", "Mirror"],
        mitigations=["M-SHARED", "M-KEPT"],
        threat_actors=["Nation state"],
        tags=["Public"],
    )
    tm.Threat(
        "T-SECRET",
        components=["Build machine", "Mirror"],
        mitigations=["M-SHARED", "M-SECRET"],
        threat_actors=["Nation state", "Insider"],
    )
    return tm, [updates, publishing]


def test_include_tags_keeps_tagged_items_and_what_they_use() -> None:
    tm, scenarios = split_model()
    report = tm.Report(scenarios, include_tags=["Public"]).generate()

    assert [t["SID"] for t in report["threats"]] == ["T-KEPT"]
    assert [s["name"] for s in report["scenarios"]] == ["Updates"]
    assert sorted(report["components"]) == ["Mirror", "Server", "Server area"]
    assert sorted(report["mitigations"]) == ["M-KEPT", "M-SHARED", "M-TAGGED"]
    assert report["mitigations"]["M-TAGGED"]["tags"] == []
    assert list(report["threat_actors"]) == ["Nation state"]
    assert report["mitigations"]["M-KEPT"]["tests"][0]["name"] == "test_a"
    findings = report["scenarios"][0]["findings"]
    assert {f["threat_id"] for f in findings} == {"T-KEPT"}
    # The included tag is on every kept item, so it is dropped. Other tags stay.
    assert report["scenarios"][0]["tags"] == ["Legacy"]
    assert report["threats"][0]["tags"] == []
    # The site is rendered from this JSON alone, so a name missing from it,
    # nested fields included, is missing from the site.
    dumped = json.dumps(report)
    for left_out in (
        "Public",
        "Release publishing",
        "Release infrastructure",
        "Signing key",
        "Build machine",
        "Unused",
        "T-SECRET",
        "M-SECRET",
        "Insider",
    ):
        assert left_out not in dumped
    ThreatModel.model_validate(json.loads(dumped))


def test_include_tags_keeps_a_component_a_kept_threat_names() -> None:
    tm, scenarios = split_model()
    tm.threats["T-KEPT"].components.append("Signing key")
    report = tm.Report(scenarios, include_tags=["Public"]).generate()
    assert "Signing key" in report["components"]
    assert "Release infrastructure" in report["components"]


def test_report_without_include_tags_keeps_everything() -> None:
    tm, scenarios = split_model()
    report = tm.Report(scenarios).generate()
    assert len(report["threats"]) == 2
    assert len(report["scenarios"]) == 2
    assert "Signing key" in report["components"]
    assert "M-UNUSED" in report["mitigations"]
    assert report["threats"][0]["tags"] == ["Public"]


def test_empty_include_tags_keeps_nothing() -> None:
    tm, scenarios = split_model()
    report = tm.Report(scenarios, include_tags=[]).generate()
    assert report["threats"] == []
    assert report["scenarios"] == []
    assert report["components"] == {}


def test_include_tags_rejects_a_kept_threat_with_a_left_out_child() -> None:
    tm, scenarios = split_model()
    tm.threats["T-KEPT"].children.append("T-SECRET")
    with pytest.raises(ValueError, match="T-KEPT lists child threat 'T-SECRET'"):
        tm.Report(scenarios, include_tags=["Public"]).generate()


def test_report_rejects_a_string_as_include_tags() -> None:
    tm, scenarios = split_model()
    with pytest.raises(ValueError, match="Included tags"):
        tm.Report(scenarios, include_tags="Public").generate()
