# MacSOC Detection Rule Authoring Guide

**Owner:** agent-10 (QA and Security Engineering)
**Describes:** implemented detection-rule behavior. Rules are declarative YAML;
no executable Python is ever loaded from rule files.

## 1. Rule format

Detection rules are declarative YAML files, versioned, stored under
`rules/<area>/` (e.g. `rules/process/`, `rules/persistence/`, `rules/malware/`).
Each rule is evaluated against normalized `Observation` objects produced by a
module.

## 2. Authoring principles

- **Declarative only:** rules are YAML data. No executable Python inside rule
  files (enforced by the detection engine).
- **Evidence-backed:** every finding references its source observations and
  evidence.
- **Explainable:** every finding carries an `explanation` and
  `recommended_actions` so an analyst understands why it fired.
- **Versioned:** rules carry a `rule_id` and are versioned alongside the module.
- **Severity and confidence are separate:** `severity` (INFO/LOW/MEDIUM/HIGH/
  CRITICAL) is impact; `confidence` (LOW/MEDIUM/HIGH) is analyst belief.
  Confidence is not a probability.

## 3. Structures modules must use

Modules must import finding/observation/evidence structures from
`core.contracts.models` (`Observation`, `Finding`, `Evidence`,
`CollectionGap`, `ModuleResult`) and must never invent their own structure.
Findings validate against `schemas/finding.schema.json`.

## 4. Adding or changing a rule

1. Create `rules/<area>/<rule-id>.yaml` (declarative YAML only).
2. Give it a unique `rule_id`, `severity`, `confidence`, `title`, `description`,
   `explanation`, and `recommended_actions`.
3. Wire it into the module's detection runner (`detections.py`) so it evaluates
   normalized observations.
4. Add a false-positive regression fixture: a known-benign synthetic observation
   that must produce no finding from this rule.
5. Add the rule to the module's test directory (module-agent owned tests).
6. Do not edit frozen files (`schemas/**`, `core/contracts/**`). Rule schema
   changes require agent-00 approval and an ADR.

## 5. False-positive regression

Every new rule should be accompanied by known-benign synthetic cases that
produce no findings. These are aggregated into the cross-module regression suite
(`tests/regression/`, agent-10, T-10-04).

## 6. What rules must NOT do

- Execute code or spawn subprocesses.
- Modify the host (MacSOC is read-only by default).
- Store passwords, tokens, cookies, or auth secrets.
- Perform automatic destructive remediation.
