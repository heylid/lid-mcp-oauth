# Vendored WIT

`0.2.0/credential-type.wit` is `lid:credential-type@0.2.0`, the interface between a credential
type and Lid's host (`typehost`). It belongs to the private `heylid/lid-credentials` repository
(its `wit/0.2.0/`), which owns it (heylid/lid-system-docs#109, contract §2); this copy must stay
identical. Don't edit it here: change it in lid-credentials and copy it again.

Copied from: heylid/lid-credentials, branch `epic-109-mcp-oauth`, commit `ac48ebe`, with one line
different: the world's `use types.{...}` list also names `callback`. As committed there, the
file doesn't parse (`name callback does not exist`: `command` takes `option<callback>` but the
world never imports the type). This copy has the fix; `scripts/check-wit.sh` fails until
lid-credentials has it too.

`scripts/check-wit.sh [branch]` compares `0.2.0/` with lid-credentials' (it needs `gh` with read
access to it); CI does the same when it has a token.
