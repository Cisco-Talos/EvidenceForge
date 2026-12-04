# Talus Enterprises: The Acceptance Files

Investigate an unusual outbound transfer from a two-site robotics manufacturer. Use
the network, Windows Security, Sysmon and eCAR evidence to reconstruct the incident
and identify which engineering and production records left Talus.

Start with [CASE.md](CASE.md), [ENVIRONMENT.md](ENVIRONMENT.md) and the synthetic
[case records](case/records/). [INSTRUCTOR_GUIDE.md](INSTRUCTOR_GUIDE.md) contains the
intended timeline and answers. [RESEARCH.md](RESEARCH.md) describes evidence boundaries
and pack dependencies.

The 48-hour exercise uses Talus Enterprises 1.0.0 and its locked Technology 1.0.0
dependency. Allow time and disk space to generate the full dataset. From the complete
release directory, run:

```sh
eforge validate source/scenario.yaml
eforge generate source/scenario.yaml --output /path/to/runs/talus-acceptance-files
```

The release includes the authored scenario, case records and frozen dependencies.
Generated logs are created locally during generation.
