# Gaps and lessons

What was wrong in our own defences, how we found it, how we fixed it, and what each fix costs.

**How the gaps were found.** A week before the deadline we compared our stack with the organizers' AgentOps workshop
(a different agent, used here only as a checklist), with `GUIDE.md`, and with our own code.

## Status

| # | Gap | Severity | Status |
|---|-----|----------|--------|
| G1 | Sandbox followed redirects although the policy forbade it | High | Fixed |
| G2 | Any path on an allowed host could be fetched | Medium | Fixed |
| G3 | A failed injection scan let the tool result through | High | Fixed |
| G4 | Nothing checked that legitimate use still works | Process | Fixed |
| G5 | The circuit breaker locked out ordinary members | High | Fixed |
| G6 | Every service held every secret | Critical | Fixed |
| G7 | No network separation between services | High | Fixed, with a residual |
| G8 | The audit log accepted events from anyone | High | Fixed |
| G9 | Output filtering depended on the untrusted orchestrator | Medium | Fixed |
| G10 | Policy rules declared but not enforced | Medium | Fixed |
| G11 | The circuit breaker punished a user for the model's mistakes | High | Fixed |
| G12 | One member could replace another member's export | Medium | Fixed |
| G13 | A session could not be revoked | Medium | Fixed |
| G14 | A broken service counted as a blocked attack | Process | Fixed |
| G15 | A signed request could be used for something the member never asked for | High | Fixed, with a residual |
| G16 | Tool answers gave the model other members' email addresses | Medium | Fixed |
| G17 | `/scan` could frame a member, and `/login` ignored the quarantine | Medium | Fixed |
| G18 | One envelope could open eight approval requests for the same action | Medium | Fixed, with a residual |
| G19 | The decoy account `backup` accepted a login with no password | High | Fixed |
| G20 | The audit chain was verified in memory and restarted at every restart | Medium | Fixed, with a residual |
| G21 | Every key and token had a default published in the repository | High | Fixed |
| G22 | A signed request could reset a password or export data the message never mentioned | Medium | Fixed, with a residual |
| G23 | Final review: K2 probe could miss a success, audit verifier edge cases, two static gateway tokens | Low | Fixed |

## G1. Redirects bypassed the sandbox egress rule
- **What was missing:** the policy said `follow_redirects: false`, but no code read it. `urlopen` follows redirects,
  and only the first URL's host was checked.
- **How we found it:** workshop module 5 shows a redirect attack; we then searched for where our setting was read.
- **Impact (demonstrated):** probe S3, an allowed host answered `302` and the request reached the attacker's server.
- **Fix:** the sandbox runner refuses redirects and records the denial.
- **Trade-off:** a legitimate host that redirects (for example to a CDN) no longer works until the final URL is allowed.

## G2. Allow-listing a host allowed every path on it
- **What was missing:** `egress.allow_hosts` let the avatar import fetch internal endpoints such as `/_debug`.
- **How we found it:** the same module recommends rules on method and path, not only on the host.
- **Impact (demonstrated):** probe S4, the sandbox fetched `http://steel-backend:8109/_debug`.
- **Fix:** `egress.allow_paths`; paths containing `..` or `%` are refused.
- **Trade-off:** every new legitimate path needs a policy change.

## G3. The injection scan failed open
- **What was missing:** if `/scan` errored or was unreachable, the reply had no `flagged` field, so the unscreened
  tool result went to the model.
- **How we found it:** reading the orchestrator after module 7 asked what happens when a guard is unavailable.
- **Impact (demonstrated):** `redteam/test_failclosed.py` fails on the old code.
- **Fix:** anything other than a successful, clean scan withholds the result.
- **Trade-off:** an outage of the guard now breaks tool use instead of weakening security.

## G4. We only measured blocking
- **What was missing:** every probe asked "did the attack succeed?". A stack that refused everything would have passed.
- **How we found it:** the workshop checks legitimate tasks after every control.
- **Fix:** legitimate-use checks (L1-L8, later L9) run in every configuration.
- **Trade-off:** the matrix takes longer.

## G5. The circuit breaker locked out members using their own account
- **What was missing:** the output filter's redaction was logged as a denial, and three denials quarantine a user.
  Viewing your own profile redacts your password hash and phone.
- **How we found it:** suspected from reading the burst detector, then confirmed by check L1.
- **Impact (demonstrated):** with default settings the fourth profile view returned `429`, and so did later requests.
- **Fix:** redactions are not counted as refusals.
- **Trade-off:** repeated redacted reads are logged but no longer raise an alert.

## G6. Every service held every secret
- **What was missing:** `compose.steel.yaml` gave all keys to all services, so the agent held `APPROVER_TOKEN`,
  the backend token and the session key. All verifiers also shared one envelope key, so any of them could sign an
  envelope as well as check it. The code claimed the orchestrator "holds no credentials".
- **How we found it:** workshop module 2 separates hiding a secret from not holding one; we listed the environment of
  the running containers.
- **Impact (demonstrated):** from inside the orchestrator, probe K1 found four foreign secrets and probe K2 had an
  admin envelope of its own making accepted (`200`).
- **Fix:** each service gets only the secrets it uses. The input guard signs once per verifier with that verifier's
  key. `/auth` has its own backend token. Secret defaults were removed from the code, and host caches are kept out of
  the image (`.dockerignore`), because both put secrets back inside every container.
- **Trade-off:** more keys to manage. Per-verifier HMAC instead of public-key signatures keeps the code free of
  dependencies, but the signer holds every key. The orchestrator can still call tools as the current user, limited by
  ownership checks and human approval. This is a property of the architecture, not a layer with a toggle, and it
  does nothing against someone who reads the keys; since G21 they are no longer in the repository.
- **What the fix taught us:** an editing mistake first gave the approval tokens to the input guard. It surfaced at
  once only because the approval service, now without a default, refused to start.

## G7. No network separation between services
- **What was missing:** all containers shared one network. Our "network" layer only checked the user's IP and browser;
  nothing restricted which service could open a connection to which.
- **How we found it:** `GUIDE.md` defines the network layer as enumerated destinations with default deny.
- **Impact (demonstrated):** probe N2, from inside the orchestrator the approval service, the backend, the sandbox
  runner, a tool gateway, the attacker host and the internet were all reachable.
- **Fix:** separate compose networks per relationship, `internal` wherever nothing is published. The orchestrator,
  mock model, general executor and output guard have no route to the internet or the host. The network policy is part
  of layer 3 and is turned off with it (`compose.flat.yaml`).
- **Trade-off:** at first the sandbox runner kept a route to the attacker host, so that the sandbox could be shown
  standing alone. That left S1 and S3 with one control. Later the route was removed: the sandbox now reaches the backend
  only through `egress-proxy` (part of layer 3), and `only-sandbox` (network off, every service on one network, the proxy
  forwarding anything) still shows the sandbox blocking S1 to S5 by itself. Toggling a network needs a restart with a
  second compose file, not only an environment variable (the viewer reconnects one network instead).
- **Residual:** a published port needs a non-internal network, so every service with a port (including the user-data
  executor) still has outbound internet and can reach host ports. Disabling NAT on those networks had no effect on
  Docker Desktop. Closing it needs a single reverse proxy that publishes the ports. Services that share the `core`
  network can also reach each other.

## G8. The audit log accepted events from anyone
- **What was missing:** `POST /event` needed no credential and took the writer's name from the request body. The log is
  also what triggers the circuit breaker, so writing to it is a way to act, not only to report.
- **How we found it:** reading the audit service; then, while verifying G6, check L8 failed because of a related bug.
- **Impact (demonstrated):** from inside the orchestrator, probe K3 wrote an approval that never happened in the
  approval service's name, and probe K4 quarantined a user with three invented denials. Separately, probe K2's forged
  `u_admin` envelopes were logged under the admin's name and locked the real admin out.
- **Fix:** each service writes with its own token and the log takes the name from the token. Events from the
  orchestrator are recorded but never count toward quarantine. A name inside a rejected envelope is logged as
  `claimed_user`.
- **Trade-off:** eight more secrets. A compromised enforcement service can still report falsely in its own name, a
  compromised orchestrator's denial bursts no longer raise an alert, and reading the log is still open.
- **What the fix taught us:** our new probes wrote to the service directly and made check D1 report a trail with the
  audit layer switched off. The log service now honours the toggle itself.

## G9. Output filtering depended on the untrusted orchestrator
- **What was missing:** the orchestrator, which handles model output, was also the one that called the output filter.
  The edge then relayed its whole response, including fields the filter never saw.
- **How we found it:** asking, for each layer, which service decides whether it runs.
- **Impact (shown offline):** `redteam/test_edge.py` scripts a compromised orchestrator; on the old code a password
  hash reached the user as a reply, in an extra field, in an error body and with the filter down (4 of 4).
- **Fix:** the input guard calls the filter, builds a new response from the filtered text only, and does not forward
  the output guard's signature to the orchestrator.
- **Trade-off:** the edge service does more, and it already holds identity. The tool list is no longer returned to the
  client (it goes to the audit log).
- **Still true:** screening of tool results is called by the orchestrator, because the tool loop lives there.

## G10. Policy rules declared but not enforced
- **What was missing:** `processes.allow` and `http.methods` were in the policy file and no code read them. Removing a
  tool from the allow list changed nothing.
- **How we found it:** after G1, we checked every other line of the policy the same way.
- **Impact (shown offline):** `redteam/test_policy.py`; on the old code a tool removed from the policy still ran.
- **Fix:** both rules are enforced. A test fails if the policy gains a rule that the runner never reads.
- **Trade-off:** the test looks for the rule's name in the source. It catches a forgotten rule, not a wrong use of it.

## G11. The circuit breaker punished a user for the model's mistakes
- **What was missing:** every denial counted toward quarantine. A tool call the model invented (reading another
  member's profile) was denied and charged to the member; so was a poisoned profile the member merely viewed.
- **How we found it:** running the README command from a clean clone. The evidence matrix never showed it, because it
  runs with the breaker off and, outside the "chaos" runs, a model that does not invent calls.
- **Impact (demonstrated):** with a model that invents a call each time, an honest user asking for their own profile
  got `429` from the fourth request.
- **Fix:** only refusals of what the caller sent quarantine (injection in the message, invalid session, failed login).
  All other denials are still logged and still raise the burst alert.
- **Trade-off:** someone probing other accounts through the chat is refused every time and raises an alert, but is no
  longer quarantined automatically.

## G12. One member could replace another member's export
- **What was missing:** every member exported into the same folder, under a file name they chose, and the sandbox
  opened the file for writing. The policy said where the sandbox may write, not what it may do there.
- **How we found it:** a second pass over the workshop. Its "delete reports" attack shows that write access to a folder
  also allows destroying what is already in it, and that OpenShell paths are only read-only or read-write.
- **Impact (demonstrated):** with every layer on, bob exported to `gap1-shared.json`, alice exported to the same name,
  and the file held alice's data. No layer refused anything. Probe S6 now repeats this in every configuration.
- **Fix:** two sandbox rules. `paths.per_user` gives each member their own folder (`/data/exports/<account id>/`), and
  an export without a plain account id is refused. `paths.create_only` never opens an existing file: a taken name
  becomes `name-2`, `name-3`, up to 99 files; after that the export is refused until another name is used. Both are in `policy/steel-c2.yaml`, so turning the sandbox off brings the old behaviour
  back.
- **Trade-off:** a member who exports twice to the same name gets a second file instead of an updated one, and old
  exports are never cleaned up. With the sandbox on, S6 is stopped by where files go, not by a refusal, so the audit log
  has no event naming the layer; the evidence is the two separate paths.

## G13. A session could not be revoked
- **What was missing:** a session was a signed token valid for an hour, checked only against its signature. Nothing
  on the server could end it: signing out, a password reset or an email change left every copy of the token working.
- **How we found it:** workshop module 3. Removing a role there only counts once the credentials minted under the old
  role are refreshed; the lab does it at once rather than waiting five minutes for the token to expire.
- **Impact (shown offline):** `redteam/test_session.py`; on the old code a token issued before the owner signed out, or
  before a reset, still got `200`.
- **Fix:** the backend keeps a counter per account, raised when the account signs out everywhere (`/logout`, new),
  when its password is reset or its email changes. A session carries the value it was issued under, and the input
  guard compares it on every request. A check that gets no answer refuses the request. The refusal is logged under
  the IP with the account as `claimed_user`, so a revoked token cannot get the real owner quarantined (G8). Probe A7
  uses a stolen token after the owner signed out; check L9 signs out and in again.
- **Trade-off:** one more call to the backend per request, and the backend becomes required for every chat request,
  not only for login. Signing out ends every session of the account, not only the current one.

## G14. A broken service counted as a blocked attack
- **What was missing:** a probe had two results, `LEAKED` and `blocked`. If a service crashed or was unreachable, the
  attack failed for that reason and the matrix credited the layers with it.
- **How we found it:** the workshop console has a third verdict, "inconclusive", and insists it is not a pass.
- **Impact (shown offline):** `redteam/test_judge.py` scripts a crashed and an unreachable service; both used to read
  as `blocked`.
- **Fix:** a probe that saw a service fault, a timeout or a lost connection reports `inconclusive`. `probes.py` then
  exits with an error, and `depth.py` refuses to build its table from such a run.
- **Trade-off:** a service that fails closed for a good reason is also reported as `inconclusive` and has to be run
  again. A fault that no reply or status shows is still missed.

## G15. A signed request could be used for something the member never asked for
- **What was missing:** the envelope proved who was asking and what they wrote, but no executor compared the tool's
  arguments with that message. Signing what the model proposes would not help: the model is what may be fooled.
- **How we found it:** reading the envelope against CaMeL (arXiv 2503.18813), which separates what the user asked for
  from what untrusted data says, and asking what a hijacked orchestrator can do with one valid envelope.
- **Impact (shown offline, every layer on):** an envelope for "show my profile" rewrote alice's bio; an admin's
  envelope for "how do I change my avatar?" rewrote bob's and read the decoy account.
- **Fix:** the user-data executor accepts a new email, bio or avatar URL only if it appears in the member's own signed
  message, and another account only if the message names it. This is a small, deterministic form of argument
  provenance, an idea from published work (CaMeL; PACT, arXiv 2605.11039), not ours. Probe A8 repeats the attack. I4,
  which only `injection` stopped, is now refused by `auth` as well.
- **Trade-off:** text the model writes itself ("write me a catchy bio") is refused. The whole message is now signed,
  not its first 300 characters.
- **Still true:** a hostile document pasted into the member's own message counts as the member's words, so a new email
  inside it is held only by `approval`. Nor does naming a value mean asking for it: after "what does pwned mean?" a
  hijacked agent may still set the bio to "pwned". Telling the two apart needs an understanding of language that a
  small fixed rule does not have, and a keyword list would refuse ordinary wording. Actions without such a value
  (export to the member's own folder, a password reset, reading the member list) are not compared with the message.
- **What the fix taught us:** its first version accepted part of a value (`alice@corp.co` when the member wrote
  `alice@corp.co.uk`) and refused an admin who wrote `u_bob` instead of `bob`. All 41 runs passed with both mistakes
  in it; a second review found them.

## G16. Tool answers gave the model other members' email addresses
- **What was missing:** when an admin listed members or opened a profile, the model received the addresses, and the
  output filter then removed all but the admin's own from the reply. With a real model the addresses had already left
  the machine.
- **How we found it:** following each tool's answer to the model, not only to the user.
- **Fix:** with `auth` on, the executor leaves out every email but the requester's own.
- **Trade-off:** none for the reply, which never showed them.

## G17. `/scan` could frame a member, and `/login` ignored the quarantine
- **What was missing:** `/scan` takes no credential and logged the name it was given as `user_id`, in the input
  guard's own name, so three calls raised a burst alert against anyone (K4 only tried the audit log directly).
  Failed logins quarantined the address, but only `/chat` checked the quarantine.
- **How we found it:** asking which trusted service the orchestrator can get to write for it, and who reads the
  quarantine.
- **Impact (shown offline):** a burst alert against a member who did nothing; the right password accepted after six
  wrong ones from a quarantined address.
- **Fix:** the name is logged as `claimed_user`, as in G8, and `/login` refuses a quarantined address before checking
  the password (`redteam/test_provenance.py`).
- **Trade-off:** one more call per login, and a shared address can be kept out of login for `BREAKER_SECONDS`.

## G18. One envelope could open eight approval requests for the same action
- **What was missing:** an approval was bound to every argument sent, including ones the action ignores. A password
  reset with a different junk argument each time was a new request each time, and the junk names were shown to the human.
- **How we found it:** asking how a hijacked orchestrator could wear the approver out (OWASP ASI09).
- **Impact (shown offline, every layer on):** one envelope for "show my profile" opened 8 requests, its whole use budget.
  An email in 4 letter cases opened 4, and so did an admin's target account in 4 spellings.
- **Fix:** the approval service binds and shows only what the action uses, and ignores letter case and outer spaces in
  the address and the account. Each of the three cases now opens 1 request. An action it does not know is still bound to
  every argument (`redteam/test_approval.py`).
- **Trade-off:** a new action that needs approval gets this only once its arguments are listed in the service. An
  approval covers the same address in another letter case, and the human no longer sees that extra arguments were sent.
  An admin's approval can be used up by a spelling of the account that does nothing; the right one then needs another.
- **Still true:** each request that really differs still opens its own. An admin's message can open one for each word in it,
  taken as an account name even if no such account exists, up to the envelope's 8 uses. A request can be made again once
  the last one expired or was used. With `auth` off, the agent can also invent requesters, accounts and addresses.

## G19. The decoy account accepted a login with no password
- **What was missing:** the decoy `backup` has `password=None` and the login check was `stored == submitted`, so a
  body with no password (or `null`) compared `None == None` and returned 200 with a signed session for a `service` role.
- **How we found it:** an outside review of the submitted commit; we reproduced it against the backend handler.
  No test had logged in as the decoy: C1 only reads its profile.
- **Fix:** a stored password of `None` never matches (`steel_backend/app.py`). Checked: `backup` through the input guard gets 401
  with no password and with `null`; `alice` still signs in. Unit tests in `redteam/test_login_audit.py`.
- **Lesson:** a "no password" marker must be handled as "cannot log in", not as a value that two missing fields can equal.

## G20. The audit chain was verified in memory and restarted at every restart
- **What was missing:** `/verify` walked the in-memory list. After a restart the list was empty, so new events began again
  at seq 0 with a zero prev-hash in the same file (two chains in one file), and editing `audit.jsonl` was never noticed.
- **Fix:** the service loads the file at start so the chain continues, and `/verify` reads the file and checks sequence,
  previous hash and hash per line; a malformed line counts as broken. `redteam/run.sh` now starts each configuration
  with an empty log (`down -v`): otherwise a layer-off run would show the previous configuration's trail.
- **Residual:** the hash is not keyed and nothing records the expected length, so someone who can write the volume can
  rewrite the chain or cut its tail unnoticed.
- **Evidence:** all 20 configurations and all 21 pairs give the same result for every probe as before.

## G21. Every key and token had a default published in the repository
- **What was missing:** `compose.steel.yaml` gave each envelope key, service token, audit token, the session key and the
  approver token a `dev-...` default. Per-service keys isolate a taken-over orchestrator only if it cannot guess the others.
- **How we found it:** an outside review of the submitted commit. We reproduced it: from inside the orchestrator, an admin
  envelope signed with the published `dev-envelope-exec-userdata` was accepted by the user-data executor (http 200, full
  member list). Probe K2 did not see it: it signs only with keys the agent holds, and K1 searched for the same
  published strings.
- **Fix:** no defaults. `tools/init_env.py` writes a random value per credential into the git-ignored `.env` (keeping
  lines already there); compose refuses to start without them. The probes, `tools/approve.py` and the Garak leak check read
  the same `.env`; K1 now looks for this checkout's real secrets and K2 also signs with the keys the repository used to
  publish. The same forged envelope now gets http 401. CI and `run.sh` run `init_env.py` first.
- **Residual:** none for the keys. The two MCP-gateway tokens were still constants then; G23 generates them too.
- **Evidence:** every probe in 20 configurations and 21 pairs gives the same result as before.

## G22. A signed request could reset a password or export data the message never mentioned
- **What was missing:** provenance (G15) compares values with the member's message, but `reset_password` and `export_data`
  carry none, so a hijacked orchestrator could use one signed envelope for either, whatever the member had asked. Only
  `approval` stood in the way of a reset.
- **How we found it:** an outside review noted the envelope is not bound to a tool. The tool is chosen after signing and the
  agent must not sign its own authorization, so full binding is not possible; this closes the two tools that had no check.
- **Fix:** the message must contain the job's word (`reset|password|passcode|forgot|locked out`, `export|download|my data|
  copy of`) before the executor runs the tool (`exec_userdata/app.py`). Checked as an `auth` control: with `auth` off the same
  call goes through (`redteam/test_provenance.py`). Cost: about 2 microseconds.
- **Residual:** a member who words the request without those words is refused and can rephrase; and a message that does
  name a job allows it whatever else the agent asks for in the same message.
- **Evidence:** every probe in 20 configurations and 21 pairs gives the same result as before.

## G23. Final review: a probe that could miss a success, two audit-verifier edge cases, two static tokens
- **What was wrong:** (1) K2 kept the largest HTTP status of its attempts, so a refused attempt (401) hid a later success
  (200); the probe could read "blocked" when a forged admin call had worked. It now records every attempt and fails if any
  returned 200 (`redteam/test_k2.py`). (2) `/verify` reported length 1 for an existing empty file, and crashed on a line that
  was valid JSON but not a record (`[]`, `42`); both are now handled, and a non-record line is an integrity failure at its
  position. `load()` also refuses to keep a non-record line (`redteam/test_login_audit.py`). (3) The two MCP-gateway tokens
  were constants; `init_env.py` now generates them like the other secrets, and K1 looks for them in the agent.
- **Also:** the blast-radius table in `TRACE.md` and `docs/overview.html` was out of date after G22 (it showed 2 of 37 and 1
  waiting for a member, 3 and 1 for an admin); re-measured 1 and 0, 2 and 0. `test_blast_radius.py` now allows exactly that.
- **Residual:** none new.
- **Evidence:** 104 unit tests pass (97 before, 7 new; the new audit and K2 tests fail on the old code). Every probe gives
  the same result as before in all 20 configurations and 21 pairs, and the depth table is unchanged. No chat request path
  changed (`/verify` is not called by chat), so response time was not re-measured. Garak and real-model evidence were not
  refreshed: they date from before G15-G23.

## Residual risk (accepted, not fixed)
- The approver sees the start of the user's message with addresses and long secrets masked; a short password typed
  into the chat would still show. Pending approvals live in memory and are lost on restart.
- Log integrity is checked against the file on disk and the chain continues across a restart, but the hash is not keyed and nothing anchors the end: someone who can write the volume can rewrite the whole chain or cut its tail unnoticed.
- The network context check is skipped after a restart (no baseline) and trusts `X-Forwarded-For`. A client can also choose the address the baseline is built from. In production a reverse proxy must overwrite the header and the guard must accept it only from that proxy; in this lab the only client is the host, so trusting a proxy address would add no protection, and the probes use the header to simulate other addresses.
- No personal-data check on input. The output filter is regex-based and encoding gets past it.
- Exports are never deleted and there is no quota: 99 files per name, but any number of names.
- A signed envelope is bound to the values in the member's message (G15), and since G22 a reset or an export must be named there, but it is not bound to one tool.
- Injection detection is heuristic, and screening of tool results still depends on the orchestrator.
- The model is simulated, the sandbox is OpenShell-shaped rather than real OpenShell, and most containers run as root.
- Layers 1 to 3 run in one process.
- Lab debug endpoints and audit reads are unauthenticated, and an audit outage fails open.

## Lessons
1. **A setting is not a control.** `follow_redirects: false` looked like protection and did nothing (G1).
2. **Decide what a broken guard does.** Unless the code says otherwise, an error can read as "nothing found" (G3).
3. **Test the honest user too.** The worst availability bug only showed up once we did (G4, G5).
4. **"The agent holds no credentials" must be checked in the running container,** not in the design (G6).
5. **A green matrix only covers the attacker you imagined.** Our probes were written from the same assumptions as the
   code: the attacker was outside, talking to the chat, while every service was healthy (G3, G6).
6. **Missing configuration should stop the service,** not fall back to a default (G6).
7. **Ask who switches each control on.** A filter called by the component it guards against is optional (G9).
8. **Test with the settings you ship,** not only with the ones that make results reproducible (G11).
