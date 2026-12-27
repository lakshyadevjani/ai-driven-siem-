# SOC investigation: authentication anomaly and reconnaissance candidate

**Dataset:** `examples/synthetic_events.json` — entirely fictional. Addresses are documentation ranges; timestamps and account labels are synthetic. The generator creates only JSON; it initiates no connections or attacks.

## Evidence timeline (UTC, fictional)

- 09:00:00: routine successful sign-in from a separate source.
- 09:00:03–09:00:35: five failed authentication events involving `ops@demo`.
- 09:00:46: successful authentication involving the same source and account.
- 09:01:20–09:01:41: eight distinct destination ports appear in unrelated synthetic network metadata.
- 09:01:50 onward: normal requests to the same web port (negative control).

## Triage

1. **AUTH-001 (High):** investigate the repeated failures. Review account owner, MFA and authentication context. Administrative scripts or forgotten passwords may explain the pattern.
2. **AUTH-002 (High):** prioritize verifying the subsequent success. Review session creation, expected activity, and the affected account's role. The fixture alone cannot establish compromise.
3. **NET-001 (Medium):** determine whether the activity represents approved monitoring, maintenance or unauthorized probing. No scanning is executed by this project.
4. Record findings and status in the console. In a real SOC, use approved incident policy and escalation procedures. No automatic containment exists.

## Investigation workflow

- Review the ATT&CK hypothesis attached to each rule: AUTH-001 → [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/); AUTH-002 → [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/); NET-001 → [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/). No technique is established merely by matching a rule.
- Filter and search by severity, status, rule, source, target or ATT&CK ID.
- Compare matched evidence against all related source/target events. Context events need not have triggered the rule.
- Record the investigation disposition and notes; a false positive requires a reason. Changes are recorded with prior status, analyst and timestamp in local SQLite. The dashboard/report displays at most the most recent 100 changes.
- Export a JSON report for the fictional incident, containing the finding, recorded reviews and categorized timeline. Do not share real operator notes inadvertently.

## Expected result

Three candidates from 19 events. Benign repeated connections to a single port and an unrelated sign-in should not trigger these rules. This curated scenario is a functional demonstration, not a statistical accuracy benchmark.
