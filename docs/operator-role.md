# The role Operator

Operator repairs a project without screens, confirmations, and guards. Its key opens one door only, and the network cannot reach that door.

## What it can and cannot do

- **Rights do not stop it:** suspended places, confirmations, the last owner. When an organization is left without an owner, the answer carries a warning.
- **The database stops it like everybody:** the journal and receipts are not rewritten, an ended delegation and an erased person do not come back.
- **The client sees its keys and not its work:** issuing, replacing, and revoking a key is written to the journal of every organization, what Operator does with it is not.
- **Target organization:** every organization-scoped route through the door takes `X-Tenant-Id: <organization_id>` next to `Authorization: Bearer <key>`. `GET /v1/auth/keys/current` needs no `X-Tenant-Id`.
- **Allowed HTTP actions:** `GET /v1/auth/keys/current`, `GET /v1/auth/me`, checking subject rights (`POST /v1/auth/can` with `subject_token`), managing roles, role assignments, and personal permissions (`/v1/auth/roles`, `/v1/auth/roles/create`, `/v1/auth/roles/{role_id}`, `/v1/auth/roles/assignments*`, `/v1/auth/roles/personal*`), managing services (`/v1/auth/services`, `/v1/auth/services/{id}`, `/on`, `/off`), managing agents (`/v1/auth/agents`, `/v1/auth/agents/{id}`, `/disable`, `/enable`), managing service and agent keys (`/v1/auth/{services,agents}/{id}/keys`, `/replace`, `DELETE`), acting on work subjects (`/v1/auth/work/delegations/{id}/revoke`, `/v1/auth/work/results`, `/v1/auth/work/check`, `/v1/auth/work/receipts`), revoking a specific session (`POST /v1/auth/logout` with `session_id`), and any host route guarded by `require_access`.
- **Refused HTTP actions:** own effective permissions (`GET /v1/auth/rights`), human login factor mutations (`/v1/auth/totp/*`, `/v1/auth/passkeys/register/*`), personal consents (`/v1/auth/consents*`), self-erasure (`/v1/auth/privacy/erasure`), delegating work to an agent (always requires a person behind the delegation), service JWT exchange (`POST /v1/auth/oauth/token`, Operator gets no tokens), and managing Operator keys over HTTP (CLI command only).

## The door

Operator access is disabled by default. To enable the local listener, set `--operator-socket` to a Unix socket path. Without that setting the server does not poll for operator keys or create a socket. The operator forwards the socket to itself over SSH. A leaked key without a login on the server opens nothing.

1. **Folder.** It belongs to the user of the application, one group may enter it, nobody else:

   ```sh
   install -d -m 2750 -o 10010 -g operator-door /run/project-door
   ```

   In a container mount it: `-v /run/project-door:/run/door`. The server refuses a folder that everybody can enter.
2. **Socket.** `OXI_AUTH_OPERATOR_SOCKET=/run/door/blue.sock`. Two releases side by side need two names, or the newer one finds the name taken and stays without a door. An application that embeds the module spawns `OperatorDoor::new(socket, &state).serve(app, shutdown)` next to its own listener.
3. **SSH.** The login of the operator is a member of the group. The operator opens:

   ```sh
   ssh -N -L 127.0.0.1:8471:/run/project-door/blue.sock project-server
   ```

   and works with `http://127.0.0.1:8471`.

With a socket configured, the door is shut while no key of Operator works. The first key opens it within five seconds, without a restart. Two weeks before the last key ends, and then once a day, the technical journal says `operator_key_ends_soon`. If nobody issues another one, the door shuts with `operator_door_shut_by_term`.

## Verify the access boundary

The socket identifies the local transport. It cannot identify a remote network or the human at the SSH client. Restrict SSH to approved operators from the private management network, verify the server host key and keep the operator key in the project's private credential store. Keep a record of operator identity and actions in the management system. Never publish the socket through a web proxy or trust a caller-supplied header as proof of origin.

For an embedded site, extract `AuthPrincipal` and `CurrentSite`. Resolve the place with `site.known()?.place_for(caller.tenant_id())?` before calling `require_access`. The host must select the place on every request. A route that requires `InteractiveUserExtractor` remains a human-only route.

For a project write, use the key ID from the extracted `Principal::Operator`. Call `oxi_auth_pg::store::require_operator(tx, key_id, place)` inside `in_tenant` on the project's transaction before locking rows. Use the same transaction for the write. The check reads key status through the identity pool and holds a shared lock against revocation until commit or rollback. Check expiry on each request and keep transactions short.

1. In an isolated installation, create a short-lived test key. Over the local socket, `GET /v1/auth/keys/current` must return `caller = operator`. For a site request send the actual `Host` and the organization's `X-Tenant-Id`.
2. Check each configured host against its expected place. An unknown host, another organization's identifier or an absent key must be refused.
3. Use only a disposable key for the negative test on the ordinary listener. Expect 401 and `operator_key_outside`. Never send a production key to this listener.
4. Revoke the test key. Its next request must fail even while another active key keeps the socket open. Check that the organization journal records issuance, replacement and revocation without the secret.

## Keys

Only this command on the server issues, replaces, and revokes them. No route does.

```sh
oxi-auth-server operator-key issue --key-file /dev/shm/key         # works for 90 days
oxi-auth-server operator-key replace --key oxi_operator_… --key-file /dev/shm/key
oxi-auth-server operator-key revoke --key oxi_operator_…          # from the next call on
oxi-auth-server operator-key list
```

- **The text of a key is written to a new file and never printed.** Move it to the keyring of the operator and delete the file.
- **`--key`** takes the beginning that `list` shows, or the id. Never put a whole key into a command line.
- **Replacing** leaves the old key working for 24 hours, `--overlap-hours 0` revokes it at once.
- `GET /v1/auth/keys/current` with `Authorization: Bearer <key>` shows whether a key works.

## When something is wrong

- **`operator_key_outside` in the technical journal:** a key of Operator was shown at the ordinary address. It has leaked or stands in a wrong setting. Revoke it.
- **The database is down:** every key answers 503. Repair the server over SSH, there is no other key for such a day.
