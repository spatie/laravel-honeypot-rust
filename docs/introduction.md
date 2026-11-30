---
title: Introduction
weight: 1
---

Protect form submissions with an empty field that bots tend to fill and an encrypted token that records when the form was rendered. The token authenticates the randomized field name and form scope, so a client cannot rename the field or backdate the form.

`Honeypot` generates template data and implements a framework validation rule. `ProtectAgainstSpam` checks original URL-encoded POST values before a handler runs. It rejects duplicate protection fields and catches whitespace fills even when the framework's normal input middleware trims strings.

Defaults require both fields and allow submission from one second through two hours after rendering. Failed checks return a generic 422 response. Configuration errors fail during setup. Body reading and size errors retain the framework's status codes.

The package does not replace CSRF, account validation, throttling, or authentication. A client that obtains a valid form and waits can submit it. Tokens are not single-use or session-bound.

Continue with [installation](installation-and-setup.md) and [usage](usage.md).
