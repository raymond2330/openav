# Community rules

Rules contributed through pull requests. One file per malware family or campaign,
named `family_name.yar`. Follow the checklist in [`../README.md`](../README.md) and
the workflow in [`docs/community-signatures.md`](../../docs/community-signatures.md).

Once merged into `main`, CI regenerates `signatures/manifest.json` and every OpenAV
installation receives the rule with its next `openav update` (or *Update signatures*
in the app).
