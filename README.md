# Rage Against Threat Modeling

_"Some of those that work forces,</br>
are the same that burn ~crosses~ 0-days"_

`ratm` is a tool that helps you think about your threat model, generating a static site and graphs that help you navigate them.

It takes its inspiration on [PyTM](https://github.com/OWASP/pytm), but simplifying how things work, by removing dependencies to Java utilities.

This tool actually came out as a way to do the threat modeling of [dangerzone](https://dangerzone.rocks).

## Run the demo

We include a short demo showcasing how to define components, threats, boundaries and scenarios. Here is how to generate a static site out of it:

```bash
uv run demo/model.py | uvx ratm
```

## Model format

A model is a Python script that uses the `Ratm` builders. `demo/model.py` is a commented example. The script prints a report, and `ratm` turns that report into the site.

**Properties** describe components (`tm.define_properties(...)`). A threat's `requirements` are expressions over them: `prop`, `!prop`, `prop.item`, `a == b`, `a != b`, and `x | y` when any of several alternatives will do, for example `element_ids.DFD1 | element_ids.DFD2`.

A threat applies to the components it names in `components`, whether or not they meet its `requirements`, and to every component that meets all of its `requirements`. Naming a boundary covers every component inside it, at any depth. A threat needs at least one of the two.

**Threats** (`tm.Threat(id, components=[...], requirements=[...], ...)`):

| Field | Meaning |
|---|---|
| `components` | names of the components or boundaries the threat applies to |
| `requirements` | property expressions. The threat also applies to every component meeting all of them |
| `mitigations` | ids of the mitigations in place |
| `further_mitigations` | ids of mitigations being considered |
| `status` | `unmanaged`, `accepted`, `transferred`, `mitigated`, `avoided`, `inform`, `partially mitigated`, or `out of scope`. The default is `unmanaged`. |
| `impact` | `Low` (1), `Medium` (2), or `High` (3) |
| `likelihood` | `Very Low` (1), `Low` (2), `Medium` (3), or `High` (4) |
| `residual_impact`, `residual_likelihood` | the values with the mitigations in place. They default to `impact` and `likelihood`. |
| `residual_risk` | a note on the risk that remains |
| `threat_actors` | names of threat actors registered with `tm.ThreatActor` |
| `children` | ids of smaller threats that make up this one |
| `capec_info`, `comment` | description and details. If `impact` or `likelihood` is not given, the CAPEC severity and likelihood are used instead. CAPEC's five severity levels are mapped onto the three impact levels. |

Risk is impact times likelihood, from 1 to 12: 1–3 is low, 4–6 medium, and 8–12 high. The status says how the team is handling the threat. Unmanaged and partially mitigated threats count as open. Mitigations never remove a threat from the report. It is listed for every component that matches its requirements.

**Mitigations** (`tm.Mitigation(id, title=..., ...)`) have a `description` and a `status` (`implemented`, `optional`, or `proposed`). When a control is a component property, put it in the threat's requirements instead, for example `!encrypts_secrets`, so the threat applies only to components without it.

**Threat actors** (`tm.ThreatActor(name, description=...)`) must be registered before a threat can name them.

**Tags** are labels you choose for parts of the model. Components, actors, boundaries, scenarios, threats, and mitigations take a `tags` list of any non-empty strings, for example `tags=["Legacy"]` for the pieces of an older setup kept for comparison, or `tags=["Third party"]` as in the demo. The site shows each tag as a badge next to the item's name and draws tagged components dashed in the diagrams. A threat also gets the tags shared by every component it is found on, and a mitigation gets the tags shared by every threat that lists it. Tags do not change which threats apply or how risk is counted.

A report can be limited to only the threats, scenarios, and mitigations with certain tags, for example to publish a site that leaves out internal parts of the model:

```python
tm.Report(scenarios, include_tags=["Public"])
```

Using `include_tags` also keeps the components, boundaries, mitigations, and threat actors named/used by the tagged threats and scenarios. You can also use this to keep a tagged mitigation even when no kept threat lists it. Everything else is left out. The included tags themselves are dropped from the report, since as badges they would only repeat that an item was kept.

Generating the report fails with an error naming the problem when:

- a threat names an unknown component, mitigation, threat actor, or child threat, lists itself as a child, or has neither components nor requirements
- a status is not one of the values above
- an impact or likelihood is given but is not on its scale
- two threats, mitigations, or threat actors share an id or name
- `tags` or `include_tags` is not a list of non-empty strings
- with `include_tags`, a kept threat lists a child threat that is left out
- a `verification` is not one of the values above
- a test reference has an empty `repo`, `path`, or `name`, a `line` that is not a positive integer, or a `url` that is not an `http://` or `https://` URL

## Verification and tests

A mitigation's `verification` says how it is shown to work: `test`, `inspection`, `analysis`, or `demonstration`. Leave it unset until someone has classified the mitigation. `tests` lists the automated tests that check it, as `TestRef(repo=..., path=..., name=..., line=..., url=...)` objects or dicts with the same keys (`line` and `url` are optional):

```python
tm.Mitigation(
    "MIT-NO-SWAP",
    title="Swap is disabled",
    verification="test",
    tests=[
        TestRef(
            repo="example/server",
            path="tests/test_swap.py",
            name="test_swap_disabled",
            line=12,
            url="https://github.com/example/server/blob/<commit>/tests/test_swap.py#L12",
        )
    ],
)
```

ratm does not look for tests itself. The model script passes in what a scan of the code repositories found, either when it registers a mitigation or later, through `tm.mitigations[id].tests`. ratm counts every reference it is given, so leave out tests that are skipped or expected to fail.

Both fields are optional. The site's **Test Coverage** page measures them, and it is left out when no mitigation sets either one.

## The generated site

- **Summary**: counts by status, each linking to the matching threats, and the ten highest open risks.
- **Threats**: the risk register. Every threat, highest risk after mitigations first, with sorting and filters by status, threat actor, and text. Filters can be preset in the link, for example `threats.html?status=open`.
- **Backlog**: proposed mitigations, ranked by the risk they would reduce.
- **Test Coverage**: implemented mitigations verified by test, which of them have at least one test, and the ratio. It also says how many implemented mitigations are verified some other way or not classified yet, and lists mitigations that have tests but are not counted. Mitigation pages list their tests. The page appears once any mitigation records a `verification` or `tests`.
- **Scenarios**, **Mitigations**, **Threat Actors**, and **Components**, each listing threats highest risk first.
- **How to read this model** explains the statuses and scores.
- **Model internals** holds the views for people writing the model: the matching rules, the threats × components matrix, and the component properties.

Each threat, mitigation, threat actor, component, and scenario page shows the file and line that defines it. See [Source links](#source-links).

## Configuration

`ratm` reads an optional `config.toml` from the directory it runs in. Pass `--config <file>` to read another file instead:

| Key | Meaning |
|---|---|
| `title` | the site title |
| `logo` | path to a logo image |
| `github_repo` | repository URL. "Defined in" lines link into it |
| `github_branch` | branch those links use (default `main`) |
| `hide_components_with_category` | component classes to leave off the Components page, e.g. `["Actor"]` |

## Source links

Each threat, mitigation, threat actor, component, and scenario page shows the file and line of the model script that defines it, for example "Defined in demo/model.py:42". ratm records this when the model script creates the object. The path is relative to the git checkout that holds the script, or to the current directory when the script is not in a checkout. Failing both, it is just the file name.

To link those lines to the code, set `github_repo` in the site config to the repository the model script lives in, and `github_branch` if it is not `main`:

```toml
github_repo = "https://github.com/example/threat-model"
github_branch = "main"
```

A link then points to `<github_repo>/blob/<github_branch>/<file>#L<line>`. Without `github_repo`, the file and line are shown as plain text.
