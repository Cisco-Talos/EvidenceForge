# Studio example group refresh

The user reported that Settings → Install examples displayed Talus under Ungrouped after
selecting Group by project, without a search filter. Restarting Studio restored its display
under Example Scenarios. Read-only inspection found both the installation receipt and catalog
item already assigned to the existing examples project; the user had not moved the scenario.
No user database or scenario files were changed during investigation.

The frontend allowed overlapping bootstrap requests to replace the snapshot in response order.
An older response could therefore overwrite a completed installation's project assignments.
The `examples.updated` completion event also did not request a refresh in other open windows.
A deterministic hook regression reproduced both gaps. The original UI incident was not captured
in flight, so this verifies a compatible failure path rather than its exact request sequence.

`useStudio` now accepts only the latest requested reload from the current client, invalidates
pending reloads on reconnect/cleanup, and refreshes on example-install completion. A test delivers
the final installed snapshot first and the older ungrouped snapshot last, checking that both
the assignment and project remain current. Source installation, project-move policy and sealed
example releases are unchanged.

Validation: all 516 frontend tests passed, the TypeScript/production build passed, and all
14 Studio example installation integration tests passed. The existing bundle-size advisory
remains. No installer build, publication or native window retest is claimed.
