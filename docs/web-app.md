---
title: Self-host the web app
description: Configure Auth0, organization access, isolated workers, and persistent profiles for your own deployment.
---

# Self-host the web app

:::info At a glance

- **What it's for:** Host your own copy of the Threatlint web app.
- **Who it's for:** Platform engineers and administrators.
- **Before you start:** A server, an Auth0 tenant and Node.js.
  :::

The web app adds Auth0 sign-in to the same Workbench used by the desktop app. Users sign in with GitHub; [SSO is hidden for now](#sso-is-hidden-for-now). Nobody can use it without signing in. The login page advertises only providers explicitly enabled in the deployment configuration. Threatlint does not provide a local username/password login or password registration. Each verified identity has its own settings, repository sessions, reports, conversations, dashboards and running jobs. Visitors cannot select another identity's workspace by supplying a profile ID. In a company, finished reports and their findings are also published to a library that every member of that company can browse; see [Shared findings and reports](#shared-findings-and-reports).

The default deployment runs each user's Workbench in a separate Docker container with a separate named home volume. The gateway serves the page itself, and authenticates HTTP and WebSocket requests before forwarding them to that user's container. Desktop startup remains available through `npm run desktop` and the original local Workbench through `npm start`. Those local entry points keep the operating-system user's existing storage and credentials; they require neither Auth0 nor a company registry.

This reference is for administrators running their own deployment. To use the hosted service, see [Profiles and saved settings](profiles.md). The production-specific [VPS operations runbook](https://github.com/Threatlint/threatlint/blob/main/docs/web-vps-deployment.md) is maintained in the repository.

## Configure Auth0

The application uses these values:

| Setting                         | Value                              |
| ------------------------------- | ---------------------------------- |
| Auth0 domain                    | `threatlint.us.auth0.com`          |
| SPA client ID                   | `eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy` |
| Application origin              | `https://app.threatlint.dev`       |
| Allowed Callback URLs           | `https://app.threatlint.dev/`      |
| Allowed Logout URLs             | `https://app.threatlint.dev/`      |
| Allowed Web Origins             | `https://app.threatlint.dev`       |
| API identifier / token audience | `https://threatlint.dev/api`       |

These are application configuration values, including a public SPA client ID. The browser sign-in flow does not use an Auth0 client secret.

Complete the following in the Auth0 Dashboard before a production sign-in:

1. Open the existing application with the client ID above and confirm its type is **Single Page Application**, token endpoint authentication method is **None**, and its callback, logout and web-origin allowlists match the table. Use Authorization Code with PKCE through the browser SDK. Set the JWT signature algorithm to **RS256** and enable OIDC Conformant. See the [official SPA configuration guide](https://auth0.github.io/auth0-spa-js/index.html#configure-auth0).
2. Create or confirm the custom API with identifier **`https://threatlint.dev/api`** and **RS256** signing. Authorize this SPA to request access to that API under the tenant's application-access policy. The audience must identify this custom API, rather than the Auth0 Management API. The browser requests the `openid profile email` scopes for identity information. An access token may contain both this API and the tenant's `/userinfo` URL in its audience array; no custom claims or Auth0 Action are required. See [Auth0's audience documentation](https://auth0.com/docs/secure/tokens/access-tokens/get-access-tokens#multiple-audiences).
3. Under **Authentication > Social**, configure GitHub using your own production identity-provider credentials, then enable that connection for this SPA. The expected connection name is `github`; set `AUTH0_GITHUB_CONNECTION` when the tenant uses another name. `AUTH0_ENABLED_PROVIDERS` lists the comma-separated providers that are ready; the default is `github`. `sso` may be listed as well, but [is hidden for now](#sso-is-hidden-for-now). Unknown, empty or duplicate provider values fail startup. Google, GitLab and Apple sign-in were removed: a value that still lists `google`, `gitlab` or `apple` fails startup and says what to change. [Anonymous access was removed](#moving-off-anonymous-workspaces) as well: a listed `anonymous` is ignored. This public availability list needs no Auth0 Management API credential and does not create tenant connections or grant organization membership. Auth0 development keys are not a substitute for production provider credentials. Follow each provider's Auth0 setup guide for its provider-side callback and credential requirements. See [Auth0 social identity providers](https://auth0.com/docs/authenticate/identity-providers/social-identity-providers).
4. Leave enterprise identity providers under **Authentication > Enterprise** switched off for this SPA while [SSO is hidden](#sso-is-hidden-for-now), unless people already use them.
5. Disable **all Database connections** for this SPA, including `Username-Password-Authentication`, and disable database sign-up. Enable only the GitHub connection and any enterprise connection people already use. The backend also rejects Auth0 database identities whose subject starts with `auth0|`.

### Moving off Google sign-in

The gateway no longer accepts `google-oauth2|…` subjects. Sessions those accounts already hold end at their next request. Their saved profiles, organization memberships and access records stay on disk and still load, and company administrators can still remove them from the member list, but they cannot sign in again or be granted access. A person who signed in with Google gets a new, empty profile when they sign in with GitHub or another provider, because the profile is keyed by the verified subject. Unless Auth0 has linked the two accounts under one subject, an administrator adds the new identity to each company again. Disable the `google-oauth2` connection for this SPA in Auth0 as well.

GitLab sign-in was also removed. If you created a GitLab custom social connection in Auth0 for it, disable or delete it, so Auth0's own sign-in page cannot offer it.

### Moving off Apple sign-in

Apple sign-in was removed in the same way. The gateway no longer accepts `apple|…` subjects, and sessions those accounts already hold end at their next request. Their saved profiles, organization memberships and access records stay and still load, and company administrators can still remove them, but they cannot sign in again or be granted access. Someone who used Apple gets a new, empty profile when they sign in with GitHub, and an administrator invites that account to each company again.

Before you update, take `apple` out of `AUTH0_ENABLED_PROVIDERS`: a list that still names it fails startup. `AUTH0_APPLE_CONNECTION` is no longer read. Disable the `apple` connection for this SPA in Auth0 as well.

Also check that every company has an administrator who signs in with GitHub. An administrator whose sign-in was removed, Apple or Google, no longer counts as the one a company must keep, so the last administrator who can still sign in cannot step down or be removed. If a company's only administrator used a removed sign-in, nobody in it can invite, approve or change roles. To recover it, add a GitHub account to the Auth0 organization, name its subject in `THREATLINT_ADMIN_SUBJECTS`, restart the gateway and sign in to that company with it. Use an account that no administrator has given a role there or removed from it: a role assigned in Threatlint, which includes joining through an invitation, wins over this setting, and a removed account is refused.

### SSO is hidden for now

The login page does not offer enterprise SSO, and invitations name only GitHub. The support for it stays in the code:

- A deployment that lists `sso` next to `github` starts as before. The gateway logs one line and leaves `sso` out of `GET /auth/config`, so no page offers it. A list that holds only `sso` fails startup, because the login page would offer nothing.
- The gateway still accepts a verified enterprise identity, and open sessions continue. This hides SSO; it does not block it. People who signed in only with SSO find no button for it once their session ends, administrators included, so give each company an administrator who signs in with GitHub first. To block SSO, disable the enterprise connections for this SPA in Auth0.
- To offer it again, take `sso` out of `HIDDEN_PROVIDERS` in `web/lib/auth0-config.cjs`. The login page then shows **Continue with SSO**, which uses Auth0 Universal Login, where the tenant's connection discovery and enterprise policy select the provider.

### Moving off anonymous workspaces

Earlier versions could offer **Continue as an anonymous user**, a 24-hour workspace without an account. It was removed: everyone signs in with an account.

- A deployment that still has `anonymous` in `AUTH0_ENABLED_PROVIDERS` starts as before. The gateway ignores the entry, logs one line that says so, and the login page does not offer it. Take it out of the list when you next edit the settings. A list that holds only `anonymous` fails startup, because nobody could sign in.
- Anonymous sessions that were still open end when the new version starts. Their next request leads to the login page.
- Nothing saved is deleted. The identity records stay in the gateway state (`identities.json`, or the PostgreSQL database when configured) and still load, and each workspace's profile volume stays on the server, but nobody can open them again. Remove old profile volumes yourself if disk space matters: the profile IDs are the `id` values of the identity records whose issuer is `https://anonymous.threatlint.invalid/`. Earlier versions dropped the records of workspaces that had ended, so a volume with no identity record can also be one of these.
- Nothing moves over to an account. Signing in opens that account's own workspace.

Auth0 Dashboard changes require tenant administration. The repository includes no tenant credentials and does not automatically configure APIs or provider secrets. Organization self-service uses the separate, optional server-side Management API configuration below. The supplied domain and client ID alone do not establish that tenant settings are complete.

## Authentication and profile identity

The browser uses the official `@auth0/auth0-spa-js` SDK for Authorization Code with PKCE. The gateway uses the official `@auth0/auth0-express-api` SDK to validate the API access token's signature, issuer, audience and authorized SPA client. It then obtains identity information through the official `@auth0/auth0-auth-js` SDK's UserInfo operation and binds the resulting server session to that identity. Session cookies are HttpOnly and bounded by the validated access token's expiry.

Personal profiles use the verified issuer and subject (`iss` + `sub`), which map to a stable internal profile ID. Company profiles additionally include the verified Auth0 organization ID. Email addresses are display information and never merge profiles. Signing into the same identity and organization on another browser restores that profile's saved settings. Different identity-provider accounts remain separate unless Auth0 has already linked them under the same verified subject.

## Company sign-in

Users first sign in with a configured provider. With organization management enabled, Threatlint looks up the verified identity's Auth0 memberships, including memberships added before the person's first Threatlint visit. It opens a single organization automatically, offers a choice when there are several, and offers organization creation when there are none, with the hint "Expecting an invitation? Open the link in your email." A person who opens an [invitation link](#invite-members) skips this choice: after sign-in, Threatlint accepts the invitation and opens that organization. A personal profile remains available. Choosing an organization starts a second organization-scoped Auth0 authorization; the initial personal cookie alone cannot enter it. This section and the next describe organizations in Auth0, which is the default; [Organizations in Supabase](#organizations-in-supabase) works differently.

Existing company entry points remain available at `https://app.threatlint.dev/c/<slug>/login`. Administrators may seed their names through a service-owned JSON registry and set `THREATLINT_COMPANIES_FILE` to its absolute path. Start with `web/companies.example.json` and replace the example organization IDs with real IDs from the configured tenant:

```json
[{ "slug": "acme", "name": "Acme", "auth0OrganizationId": "org_0000000000000001" }]
```

The zeros above are an example ID, not an existing organization. Slugs and organization IDs must each be unique. Keep this file outside the website's document root, readable by the service and writable only by administrators. Restart the gateway after seed-registry changes. Discovered and self-created organizations are saved separately in the persistent gateway state; this seed file need not be rewritten. When both sources describe the same organization ID, the seed file controls its name and slug.

In Auth0, enable Organizations for this SPA and select **Both** personal and business users (`organization_usage=allow`) to retain personal sign-in. Create each organization, enable its approved connections and add its members. Organizations availability depends on the tenant's Auth0 plan. Do not assume email-domain matching grants membership; with a Both application, provision membership explicitly through the Dashboard or an authorized management workflow. See [organization behavior](https://auth0.com/docs/manage-users/organizations/configure-organizations/define-organization-behavior) and [auto-membership requirements](https://support.auth0.com/center/s/article/organization-auto-membership-feature-requirements).

The browser SDK passes the server-provided immutable Organization ID through its `organization` parameter. All companies use the same root callback `https://app.threatlint.dev/`; no per-company Auth0 callback is needed. The gateway requires the validated token's `org_id` to match the chosen organization and, when Management is configured, checks current Auth0 membership. A URL slug, email match or email domain cannot grant company access. Company A, company B and personal profiles remain separate for the same person. See [Auth0 organization tokens](https://auth0.com/docs/manage-users/organizations/using-tokens).

### Enable organization discovery and administration

This requires an Auth0 tenant plan with Organizations and a separate **Machine to Machine** application. Its secret belongs only in the gateway's restricted service configuration, never in the SPA, browser, worker environment, repository or image.

1. Authorize that M2M application for the same tenant's **Auth0 Management API**. Grant only `read:organizations`, `create:organizations`, `read:organization_members`, `create:organization_members`, `delete:organization_members`, `read:organization_connections`, `create:organization_connections`, and `read:users`. Threatlint requests these scopes with a server-side client-credentials exchange; the browser still requests the Threatlint custom API audience.
2. Set `AUTH0_MANAGEMENT_CLIENT_ID` and `AUTH0_MANAGEMENT_CLIENT_SECRET` on the gateway. Both are required together. These credentials must belong to the tenant configured by `AUTH0_DOMAIN`.
3. Set `AUTH0_ORGANIZATION_CONNECTION_IDS` to the comma-separated Auth0 connection IDs approved for newly created organizations, such as `con_...`. Use connection IDs rather than social connection names. These connections must already be configured for the SPA. Include every connection invited members sign in with, such as GitHub, or the organization sign-in after they accept fails. Without this list, existing membership discovery and administration work, but organization creation is disabled.
4. For existing organizations, disable **Membership on Authentication** and any applicable organization sign-up option on their connections. New organization connection requests set `assign_membership_on_login: false` and omit provider-inapplicable sign-up fields. Only the creator is explicitly added. A shared connection or matching email domain must never automatically enroll someone.
5. Restart the gateway, sign in, and verify organization discovery, creator administration, an invited member's first sign-in, and last-administrator protection. Verify that signing out and choosing the personal profile restores its separate settings.

The app generates each new organization's name/slug and records its creation request before calling Auth0. Retrying that request resumes it after a network failure or gateway restart. A completed retry never re-adds a removed creator or reverses a later role change. Preserve `organizations.json`, `organization-operations.json`, `identities.json` and the `management` directory with the rest of gateway state.

Without Management credentials, existing seeded organization sign-in continues to work. Discovery, creation, complete administrator member lists, invitations, and membership changes show an unavailable error; they do not pretend an empty list means the identity has no memberships. Existing profile-ID role assignments remain available for compatibility. With Management enabled, successful membership checks are cached for at most five seconds; a failed refresh denies access rather than using an expired result. Auth0's membership indexes are eventually consistent, so external changes can take longer to appear. Removals through Threatlint revoke that company identity's cookies and sockets immediately, while retaining its saved profile data.

See Auth0's [user organization lookup](https://auth0.com/docs/api/management/v2/users/get-user-organizations), [organization creation](https://auth0.com/docs/api/management/v2/organizations/post-organizations), and [organization member listing](https://auth0.com/docs/api/management/v2/organizations/get-organization-members) API references.

### Create Supabase users on sign-in

This is off unless you turn it on. The gateway can give everyone who signs in with GitHub a user in the team library's Supabase project ([deploy/supabase/README.md](../deploy/supabase/README.md)), so the library owner no longer creates each account by hand. It creates the user the way that guide's **Add a member** step does: confirmed, with no password. It never makes them a library member: the owner still adds their `threatlint_members` row, so a new user sees no shared report until then.

**Leave it off when the desktop app signs in to the same project with GitHub.** A user made from an email address can also sign in by email, and Supabase links the person's later GitHub sign-in to that user. Organizations accept only accounts that sign in with GitHub alone, so that person is refused in the desktop app. To find and repair such accounts, see [Sign-in with GitHub only](../deploy/supabase/README.md#sign-in-with-github-only). Turn it on only for a library whose members sign in with an emailed code.

1. In the Supabase project, open **Project Settings → API Keys** and create a secret key (`sb_secret_…`) for the gateway. A legacy `service_role` key also works.
2. Set `THREATLINT_SUPABASE_URL` to the project URL and `THREATLINT_SUPABASE_SECRET_KEY` to that key in the gateway's restricted service configuration. The key bypasses row-level security: never put it in `org.json`, an installer, the browser or a worker. Profile workers do not receive it.
3. Set `THREATLINT_SUPABASE_CREATE_USERS=1`. The project and key alone create no users: [invitations](#invitations-and-organizations-in-supabase) use them too. Before this setting existed, they did, so a gateway that has them without the setting says at startup that it creates no users; set it to `0` to leave that line out.
4. Restart the gateway. It does not start with this key when it [shares the organizations of the desktop app](#organizations-in-supabase). A key that is not a secret or `service_role` key, a missing URL, or a URL that is not a Supabase project host (see `THREATLINT_SUPABASE_ALLOWED_HOSTS`), or another value than `1` or `0` for the setting, stops startup with a message that names the setting.

Only a GitHub sign-in creates a user, and only when GitHub marked the email verified. Enterprise SSO sign-ins do not. An email that already has a user is left as it is. If Supabase cannot be reached or refuses, sign-in still completes, the gateway logs the reason without the email address, and the person's next GitHub sign-in tries again.

### Invitations and organizations in Supabase

This is for a gateway with organizations in Auth0, the default. One that [shares the organizations of the desktop app](#organizations-in-supabase) must not have the project's secret key.

In production the gateway keeps its organizations and member invitations in the same Supabase project, so every gateway replica and restart sees the same invitations. They are in the tables of [`0002_threatlint_gateway_directory.sql`](../deploy/supabase/migrations/0002_threatlint_gateway_directory.sql): organizations, invitations, each link sent, the accounts waiting for approval, and the history of each invitation.

1. Apply both migrations to the project ([deploy/supabase/README.md](../deploy/supabase/README.md), step 1).
2. Set `THREATLINT_SUPABASE_URL` and `THREATLINT_SUPABASE_SECRET_KEY` as in steps 1 and 2 of [Create Supabase users on sign-in](#create-supabase-users-on-sign-in). Leave out its step 3: invitations need no Supabase users.
3. Set `THREATLINT_SUPABASE_ENCRYPTION_KEY` to 32 random bytes in base64 (`openssl rand -base64 32`) in the same restricted service configuration. Never put it in the SPA, browser, profile workers, image or repository; profile workers do not receive it. Back it up with the gateway's other secrets: without it, the encrypted columns cannot be read again.
4. Restart the gateway. A key that is not 32 bytes in base64 stops startup with a message that names the setting.

The gateway encrypts every invited email address, the names of inviters and of accounts waiting for approval, and the organization names with AES-256-GCM before they leave it, bound to their row and column. To find an open invitation to the same address, it stores an HMAC of the address as well. Supabase never holds the key. Auth0 subjects (`github|123`) and Auth0 organization IDs stay readable; Auth0 holds them in clear as well. A link's token is stored only as its SHA-256 hash.

Only the gateway reaches these tables: their rights are revoked from every API role, the secret key's `service_role` included, and the gateway calls `security definer` functions that only `service_role` may run, and from [migration 0010](../deploy/supabase/README.md#organizations-in-the-web-app-migration-0010) on also the gateway's own database role. Nothing is deleted. An invitation ends with a status: `accepted`, `revoked`, `declined`, `expired` (recorded by the organization's next change after its link expired) or `withdrawn` (its email could not be sent). A trigger refuses every `delete` and `truncate`. To rotate the key, see [deploy/supabase/README.md](../deploy/supabase/README.md), step 7.

Each new organization is saved there before its creation completes, and at every start the gateway saves the organizations it knows and moves any invitations an earlier gateway kept in `management/invitations.json` into the project, once. An earlier invitation that is still open, for an address the organization has invited again since, is moved as revoked: the newer invitation's link is the one that works. Without the project and the key, a gateway on any address other than `127.0.0.1`, `localhost` or `[::1]` refuses invitations and organization creation with 503 and code `invitation_store_unavailable` (or `organization_operation_unavailable`), naming what to configure; sign-in and everything else keep working. A loopback development gateway without them keeps the same records, encrypted and never deleted, in `management/invitations.json` with its key in `management/invitations.key`.

There are no password-creation commands, local password endpoints or development authentication bypasses. Old `accounts.json` files from the earlier local-account implementation are ignored. Their profile files are retained, but federated sign-in creates its own profile; legacy data is not automatically associated by matching email. Any future migration must explicitly prove the destination identity and preserve the source data.

### Organizations in Supabase

The web app can use the organizations of the desktop app: one list, in the team library's Supabase project, with the same members, roles, invitations and [access through a GitHub organization](shared-library.md). `THREATLINT_WEB_ORGANIZATIONS` chooses where the gateway takes its organizations from: `auth0` (the default) or `supabase`.

> The [model services](#the-organizations-model-on-the-web) of an organization are the same in both apps, and so is its model, which runs here when an administrator allows it. Its [reports](#the-reports-of-an-organization) are the same too, once the library owner has set that up. Its other connections are still separate from those of the desktop app, and **Metrics** here counts your own reports only. Nobody can be invited by email. An administrator adds people by GitHub username or connects a GitHub organization.

To turn it on:

1. Prepare the project up to [migration 0012](../deploy/supabase/README.md#who-may-change-connections-and-the-model-migration-0012) and [connect the web gateway](../deploy/supabase/README.md#connect-the-web-gateway). Migration 0010 is enough to start. Without [0011](../deploy/supabase/README.md#the-organizations-model-in-the-web-app-migration-0011), whoever gets the gateway's connection string can open every saved key of the organizations. Without 0012, they can change the connections, or make a member's desktop app on a new computer open an organization of their own, so that members' desktop apps send source code and findings to them. The project's [Site URL](../deploy/supabase/README.md#the-site-url) must not be this web app, nor another address on its server: otherwise somebody who breaks into the server can get the Supabase sign-in of a member who opens the web app, and act as that member in the desktop app.
2. [Count the organizations](#count-the-organizations) that the gateway has now. If there are any, it does not start with these settings: [set them aside](#set-organizations-aside) first, if nobody needs them any more.
3. Set `THREATLINT_SUPABASE_CREATE_USERS=0` and `THREATLINT_SUPABASE_SECRET_KEY` to nothing. The gateway does not start with a secret key here: with it, somebody who breaks into the server could open every key saved in the project. So it cannot create Supabase users either. If you may go back later, first keep a copy of the key that only root can read, outside this server's settings, and one of the encryption keys (the previous ones too) that the gateway used for [invitations by email](#invitations-and-organizations-in-supabase). Set those to nothing as well. Nothing here needs them.
4. In the same edit, set `THREATLINT_WEB_ORGANIZATIONS=supabase`, `THREATLINT_ORGANIZATIONS_DATABASE_URL` (the connection string of the login `threatlint_gateway`), `THREATLINT_SUPABASE_URL` and `THREATLINT_SUPABASE_PUBLISHABLE_KEY` on the gateway.
5. Only now restart the gateway. A missing or wrong setting stops the start with a message that names it and never its value.

To go back, stop the gateway first. If you set organizations aside, [put them back](#set-organizations-aside): without their list the gateway starts all the same, without them, and can write a new list. Then set `THREATLINT_WEB_ORGANIZATIONS=auth0` and put back every other setting that you changed, above all a URL and a secret key that belong together: with `auth0` the gateway sends the key to that URL at every start. Start the gateway. Whoever had an organization open signs in again.

The connection string is a secret: with it, somebody can act as any member of every organization. With migration 0012 they cannot change its connections, model and settings; without it, they can. That stays so with [migration 0013](../deploy/supabase/README.md#an-administrators-changes-in-the-web-app-migration-0013): a change in the web app goes with the administrator's own sign-in, not with this login. The gateway takes it out of its environment at the start and gives it to no profile worker.

What people see:

- **The sign-in page lists their organizations and invitations**, the same as in the desktop app. They open an organization, answer an invitation, or continue with the personal workspace. Somebody without an organization can create one. After a sign-in the only organization of a person opens by itself, if they have opened it before. **Check again** asks the project once more.
- **The menu at the top right** switches between organizations, checks for invitations, creates an organization and leaves one, as [in the desktop app](shared-library.md). Every open tab then follows to the organization that was opened. Switching stops a review that runs in the window, so the page asks first.
- **Settings → Access** has the members and their roles. An administrator adds somebody by GitHub username.
- **Members of a [connected GitHub organization](shared-library.md#members-of-a-github-organization) get in by themselves.** An administrator who owns the GitHub organization connects it under **Settings → Access → GitHub organization**. **Connect** opens a small window that signs them in with GitHub anew, with the account they use here: the server's own session is not enough to connect. The window closes by itself when the sign-in service still knows them. If it was another account, they switch on github.com and choose **Connect** again. Allow pop-ups for the site. If the window is closed first, nothing is connected and what was typed stays. This needs the [web app's function](../deploy/supabase/README.md#organizations-in-the-web-app-migration-0010) with its three settings; without them the page says that the project is not set up for it.
- **A connected GitHub organization can bring many people at once.** Everybody who signs in gets a Workbench. [Give the server enough memory](#profiles-memory-and-the-size-of-the-server) before you connect a large one.
- **Whom a confirmed administrator adds or invites here is confirmed**, as in the desktop app. When they make a role higher, a question confirms it. Those who get in through a GitHub organization that such an administrator connected here are confirmed too. This needs [migration 0013](../deploy/supabase/README.md#an-administrators-changes-in-the-web-app-migration-0013) and the administrator's [recent sign-in](#changes-by-an-administrator). Administrators and analysts who got their role here before are confirmed one by one under **Settings → Access**, in either app. Until then they cannot use the organization's saved connections and model. See [See and change the members](shared-library.md#see-and-change-the-members).
- **When access is paused, cannot be checked or has ended**, the sign-in page says so, and other organizations and the personal workspace can be opened from there.

What is different from organizations in Auth0:

- **People sign in with GitHub.** Only a GitHub account can be in an organization. Somebody who signs in another way has a personal workspace.
- **Signing in opens the personal workspace.** An organization is opened after that. The gateway then asks the project and, for a member, replaces the browser session by one with that organization, which lives no longer than the one before. The old cookie stops working.
- **`/c/<slug>/` serves only the organization that the session has open.** Every other address goes to the login page, whether there is such an organization or not.
- **The project alone decides who may do what.** `THREATLINT_ADMIN_SUBJECTS`, the roles claim, the companies file, the Auth0 Management settings and roles saved on the gateway have no effect in organizations. The routes `/auth/organizations`, `/auth/invitations` and `/api/access/` (but `GET /api/access`) answer 409 with code `organizations_moved`, and whoever may not use them by role still gets 403.
- **The gateway does not start while it still has organizations of Auth0.** They cannot be moved, and their people would lose them without a word. [Count them](#count-the-organizations) first. If nobody needs them any more, [set them aside](#set-organizations-aside).

What the project says of a member holds within seconds. The gateway asks again after 3 seconds and counts an answer for at most 9. It asks for up to 500 people in one question, so this does not depend on how many use the web app:

| The project says                                            | Requests                                           | Open sockets                  | Work that runs in the background                  |
| ----------------------------------------------------------- | -------------------------------------------------- | ----------------------------- | ------------------------------------------------- |
| Member                                                      | By role                                            | Stay; closed for a viewer     | Goes on; a viewer's is stopped                    |
| Member of a suspended organization                          | By role, but nothing starts: 409, code `suspended` | Closed                        | Stopped; nothing is published                     |
| No member any more, or not accepted                         | The session ends                                   | Closed                        | Stopped                                           |
| Paused: GitHub has not confirmed the membership for an hour | 409, code `paused`                                 | Closed                        | Goes on for at most an hour; nothing is published |
| Nothing: the project does not answer                        | 503, code `access_unknown`                         | Closed after about 10 seconds | Goes on for at most an hour; nothing is published |

**In a suspended organization** administrators and analysts keep their role, as in the desktop app. They can still read, cancel, remove, change their own settings and sign-ins, connect their own sources and clone a repository. Starting work, writing to a tracker, recording a decision and changing or using a connection of the organization are refused, and a line at the top of the page says why. When the gateway first sees the suspension it stops the person's runtime once, with everything it has only in memory: a clone or a Codex sign-in under way, connected sources and finished review sets. Saved reports stay. The page opens no socket until the suspension ends.

A review or a chat that runs over a socket ends when that socket is closed. Review sets, scanner sets, imports and jobs are the work in the background. A change of a connection or a tracked finding that waits for another one, or for a provider, is asked about again before it is made. A pause or an outage ends no session: everything opens again when there is an answer, and personal workspaces are not touched by either. Somebody whose organization is paused can still open another one, or `/login?workspace=personal`. The gateway asks GitHub about people who use the web app every 20 minutes, so a membership through GitHub is not paused while GitHub answers.

GitHub answers a gateway without credentials about 60 questions an hour, so administrators share **Find**: 10 usernames an hour for one person and 25 for all, of which the last 10 are for people who have asked fewer than three times. When these are used up, Find says that GitHub does not answer for now. An invitation by username works all the same. Changing or removing somebody who was found that way and has not accepted yet may need a question too, and then has to wait.

### The reports of an organization

An organization has one report library for the web app and the desktop app. A report that a member finishes in one shows in the other, with the same owner, findings and files, and is marked **Yours** in both when it is yours. The library owner sets it up once, with [migration 0015 and the function `threatlint-report-files-web`](../deploy/supabase/README.md#reports-in-the-web-app-migration-0015). The gateway needs no new setting.

- **Who sees and deletes reports** is the same as [in the desktop app](shared-library.md): every member sees all of them, an administrator or analyst deletes any, and a viewer deletes none, not even one of their own from before. A delete is for both apps.
- **Reports arrive as described under [Shared findings and reports](#shared-findings-and-reports)**, from the running Workbench of the member. The [limits are those of the project](../deploy/supabase/README.md#limits-and-organizations): how much may be published in a day, and not how many reports there are.
- **What a viewer has is not published**, nor what somebody has who is signed in nowhere any more. It waits in their Workbench, and the list tells a viewer, and everybody in a suspended organization, how many of their own reports wait there. Once they are signed in again, or are an analyst again, it is published when their Workbench runs. Changing to another organization is no sign-out: what was finished before still goes to the organization it was made in.
- **A report that a member published from the desktop app is replaced only from there**, also when a Workbench on the web names the same one.
- **At most two people search the texts at the same time, and at most two open a report**, and each person does one of each at a time, because the project opens the encrypted texts for it. The others wait up to 30 seconds and are then told to try again. A search that the page has dropped, because somebody typed on, is not run any more.
- **People take turns at the project**: one person has at most two questions there at a time, besides a report and a file that they open and a clean-up after a delete, and the rest of theirs wait while everybody else's go on. Somebody with more than 100 waiting, or more than 8 searches, or whose own calls kept one waiting for 30 seconds, is told so (429); that is not logged, as nothing is wrong.
- **A page from before a change of organization deletes nothing.** It says that the open organization has changed: load it again.
- **When the project does not answer**, the lists say so. They never show the gateway's own library instead.

Until the project has migration 0015, the reports of organizations stay in the library of this gateway, apart from those of the desktop app, and its log says so once. The gateway asks the project again every five minutes, and never goes back once it had the library there. What its own library has of an organization then stays on the server and is not shown. Reports that are still in a member's Workbench go to the project when it runs the next time, except those that were deleted in the web app before.

Personal reports, with no organization open, stay in the gateway's library, where only their owner sees them.

### The organization's model on the web

**Settings → Integrations** lists the organization's model services above the web app's own connections, with their history, for every member. They are the same ones as in the desktop app, and an administrator [changes them here too](#changes-by-an-administrator).

**Settings → General** shows the [organization's model](shared-library.md#the-organization-model) in this web app too. It runs only when an administrator allowed it: under **Settings → Integrations** with **Also use it on the web**, or on this card with **Allow it on the web**. The web app cannot allow it by itself: that takes an administrator's sign-in, as long as the project's [Site URL](../deploy/supabase/README.md#the-site-url) is not the web app. An administrator can end it with **Stop using it on the web**, also without a recent sign-in.

The library owner prepares it once, with [migration 0011 and the function `threatlint-credentials-web`](../deploy/supabase/README.md#the-organizations-model-in-the-web-app-migration-0011). The gateway needs no new setting. It does not start while `THREATLINT_SUPABASE_SECRET_KEY` is set.

- **The server receives the key for each review**, scan set, import or conversation, just before it starts. The key is not saved, and is in no log, page or environment variable. It goes only to the worker of the person who started the work.
- **A set of reviews asks once and keeps the key in memory until it ends**, which can take hours. Ending the permission stops the next one, not one that runs. Restart the gateway to stop those too.
- **Each request for the key is decided anew** by the project: the person has to be an administrator or analyst who is confirmed, and the organization must not be suspended.
- **When the service refuses the key or the model**, the failed review says so. The card in **Settings → General** shows only that a key is missing.
- **The address of an Anthropic gateway** is refused when it is on a private network, unless you set `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1`.
- **Closing Semgrep findings as false positives** does not work with it here, because another program would get the key. A person's own model does.

Somebody who breaks into the server can get the keys of the models that were allowed. Without an administrator's [sign-in](#changes-by-an-administrator) they can get no other saved key, as long as the project's [Site URL](../deploy/supabase/README.md#the-site-url) is not the web app. What to do then is in [Connect the web gateway](../deploy/supabase/README.md#connect-the-web-gateway).

### Changes by an administrator

A confirmed administrator changes the model services, the organization's model, the members and the GitHub organization here as in the desktop app. The library owner turns it on once: [An administrator's changes in the web app](../deploy/supabase/README.md#an-administrators-changes-in-the-web-app-migration-0013). It needs no new setting of the gateway. Until then these changes are refused, and the page says that the project is not set up for them.

- **Each change goes with the administrator's own sign-in.** The gateway keeps the access token of a sign-in in its memory for at most 8 hours, and never longer than the token or the session lasts. It is in no file, log, page or answer, and no profile worker gets it. Signing out, ending the session and restarting the gateway drop it.
- **Without such a sign-in nothing is changed.** The page then asks to **Sign in with GitHub** in a small window and sends the change once more. It has to be the account of the session. After a restart of the gateway every administrator is asked once.
- **The project checks the sign-in itself**, in the Edge Function `threatlint-credentials-web`: that it comes from this web app's Auth0 tenant and application, whose GitHub account it is, and that it is no older than 8 hours. The database then decides about the person as for the desktop app.
- **A typed key** goes through the gateway to that function, which seals it. The gateway does not save it. The function also asks the model service for its models, so the gateway never opens an address that somebody typed.
- **Analysts and viewers are refused for their role**, with 403 and code `role_forbidden`, before the gateway reads what they sent or asks for a sign-in, as in the desktop app. Everybody can still open and leave an organization, accept an invitation and refresh their list, also when the open organization is suspended.
- **Reading, removing a member, withdrawing an invitation, disconnecting the GitHub organization and ending the model on the web** need no recent sign-in.

**What somebody who breaks into the server can do:** use the sign-ins of the administrators who signed in during the last 8 hours, or who sign in while they are there. In their names they can point a connection at an address of their own, allow a model on the web, and confirm an account of their own, which can then open saved keys. The history and the list of members show what was done in the web app. If you do not want to accept this, do not turn it on. To stop it at once, see [the same section](../deploy/supabase/README.md#an-administrators-changes-in-the-web-app-migration-0013).

## Organization access controls

Company members have one of three roles. The gateway enforces roles on every API request before forwarding it to a profile or the shared integration service; browser controls are only a convenience.

| Role          | Access                                                                                                                                                                                                                                                                     |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Administrator | Read data, run reviews, manage findings, configure connections and settings, and assign company roles.                                                                                                                                                                     |
| Analyst       | Read data, select personal models and session credentials, connect personal source sessions, run reviews, import or create tracker findings, sync tickets, and close proven false positives. Persisted integration credentials and organization connections are read-only. |
| Viewer        | Read data and reports and choose their own Guided/Advanced experience. Cannot run reviews, open review WebSockets, configure models or integrations, or update trackers.                                                                                                   |

Personal web profiles and the local desktop are owned by their individual user and have administrator permissions. An invitation grants **viewer** unless the administrator chooses another role. Members who joined by other means, such as the Auth0 Dashboard, default to **analyst** until an administrator assigns a role. Self-service creation explicitly assigns its creator as administrator; joining an existing organization never promotes its first visitor. To bootstrap an existing company's administrator, set `THREATLINT_ADMIN_SUBJECTS` on the gateway to a comma-separated list of exact, verified Auth0 subjects (for example, `github|123456`). This service-owned setting applies only after that subject signs into an organization of which it is a verified member. Restart the gateway after changing it and sign in again. Never use email addresses or unverified request headers as administrator selectors.

Analysts can save their own model preferences (`/api/model-preferences`), use session model credentials, and connect or disconnect in-memory source sessions (`/api/scm/connections`) inside their isolated profile. Those choices cannot change another member's runtime or the shared organization connections. Administrator permission remains required for the persisted connections in **Settings > Integrations** and for the saved ServiceNow, Semgrep, DefectDojo and SonarQube settings. Analysts can activate an administrator-configured source connection in their own runtime without seeing its token.

Alternatively, a trusted Auth0 Action may put `['administrator']`, `['analyst']`, or `['viewer']` in the access token's `https://threatlint.dev/roles` custom claim. The gateway reads this claim only after the existing official SDK verifies the token and the organization membership. A plain `role` claim, request body, UserInfo field or `X-Threatlint-Role` header cannot assign a role. When multiple recognized roles are supplied, administrator takes precedence, followed by analyst and viewer. Claim-based changes take effect at the next login. Existing sessions created before roles were introduced default to analyst until the user signs in again.

Administrators use **Settings > Access** to list actual Auth0 members, including people who have never opened Threatlint, and assign their roles. Analysts and viewers see their own role there, not the list. Matching email addresses never link identities or enroll other accounts. An administrator assignment persists across later logins, including subsequent identity-provider role claims. Membership and roles are always bound to this organization and the exact verified issuer/subject. The API prevents demoting or removing the last current administrator. Role changes affect the next API request immediately; a demotion to viewer also closes an existing review socket and stops the member's Workbench, with any review sets, imports, and jobs running in it. Removal preserves profile files, revokes the removed identity's company sessions, and stops their Workbench the same way. Removing a member directly in Auth0, outside **Roles & access**, does not stop work already running in their Workbench. If a removal's Auth0 call fails, local access stays blocked until an administrator chooses **Restore access**.

The gateway stores roles and central connection/finding records under `management/organizations/<sha256 of verified organization ID>/` inside `THREATLINT_WEB_STATE_DIR`. Personal central records use `management/personal/<profile UUID>/`. Company rename/slug changes retain this shared scope. These directories are private gateway state and are never mounted in a profile worker. Keep the gateway state volume persistent and access-restricted alongside `identities.json`. With [PostgreSQL](#postgresql) configured, these records and `identities.json` are kept in the database instead; only the encryption key files stay in the directory. Repository sessions, conversations and legacy integration credentials remain isolated in each profile. Connections and findings configured through the organization management interface are shared, and so are finished reports through the [report library](#shared-findings-and-reports).

`GET /api/access` exposes the current `role`, boolean `permissions`, supported `roles`, the `capabilities` of the app (all false on the web: they are what a person can do only with Threatlint on their own computer), and (for company administrators with Management configured) all current `members`. `POST /api/access/members` accepts `{ "subject": "github|123456", "role": "viewer" }` for a current member's role or to restore a member whose access is blocked; the earlier profile-UUID form is retained. A subject that is not a member is refused with 404: invite them instead. `DELETE /api/access/members/<encoded-subject>` removes an existing member. Normal session, same-origin and active-profile checks apply; none of these requests accepts a client-selected organization scope.

### Invite members

A new member joins only through an email invitation. Threatlint no longer looks up existing accounts by email, and the person does not need to have signed in before.

1. An administrator enters the person's email address and a role under **Invite a member**, then chooses **Send invitation**. The role defaults to viewer. Threatlint emails a link from support@threatlint.dev with the subject "Threatlint: Invitation to join {organization}".
2. The person opens the link (`https://app.threatlint.dev/invite#t=<token>`) and signs in with GitHub. They need no password and are not asked to create an organization.
3. If the account's email is verified and is the invited address, they join with the invited role and Threatlint opens the organization. A sub-address of the invited mailbox counts as the invited address: an account verified as `name+tag@example.com` (or `name+@example.com`) joins with an invitation to `name@example.com`, and the reverse, whatever the domain's own mail rules are. The domain must be the same.
4. Otherwise the invitation waits for approval: the signed-in email differs (for example, the email on their GitHub account), is missing, or is not verified. Every invitation for the administrator role waits for approval as well. **Pending invitations** then shows "Accepted by {provider} account {email}". An administrator chooses **Approve** to add exactly that account, or **Decline** to end the invitation. If someone else opens the same link before then, their account replaces the one waiting, and an approval of the earlier account is refused. While it waits, the page offers **Show my workspaces** and **Use another account**, and a later sign-in in that tab goes to the workspaces, not back to this screen. The workspaces are the account's usual list: until the approval, an account with no organization sees the usual choice to create one.
5. An account that already belongs to the organization, such as the administrator who sent the invitation and is still signed in, only opens the organization: the invitation stays pending for the person it was sent to and no role changes. An approval of an account that is already a member is refused with 409; decline it instead.

An invitation lasts 7 days and works once. **Resend** sends a new link and stops the old one; **Revoke** stops it. An organization can have at most 200 pending invitations and send at most 20 invitation emails, new or resent, in 24 hours. When a person whose access was removed opens a new invitation with the removed account, it always waits for approval and is marked as previously removed; approving it restores their access. The email names the inviting administrator's address only when Auth0 reports it as verified. An organization whose name looks like a web or email address must be renamed before it can send invitations.

Invitations need [organization administration](#enable-organization-discovery-and-administration), the [Supabase database](#invitations-and-organizations-in-supabase) and an email provider. Threatlint sends through [Resend](https://resend.com/docs/api-reference/emails/send-email):

1. In Resend, add and verify the `threatlint.dev` domain, then create an API key with sending access only. The DNS records are in [the deployment guide](web-vps-deployment.md#configure-invitation-email).
2. Set `THREATLINT_MAIL_API_KEY` to that key in the gateway's restricted service configuration. The key belongs only to the gateway: never put it in the SPA, browser, profile workers, image or repository. Profile workers do not receive it.
3. Optionally set `THREATLINT_MAIL_FROM` (default `Threatlint <support@threatlint.dev>`) and `THREATLINT_MAIL_REPLY_TO` to a mailbox someone reads. A sender or Reply-To without the key, or a value that is not an email address or `Name <address>`, stops startup.
4. Restart the gateway.

Without the key, sending an invitation answers that invitation email is unavailable. If Resend refuses or cannot be reached, the invitation is kept as withdrawn and its link never works, so the administrator can send it again; a withdrawn invitation counts against no limit. The gateway keeps invitations in [Supabase](#invitations-and-organizations-in-supabase), with only a hash of each link's token.

The invitation routes are for company administrators only; anyone else gets 403. Each answer carries an invitation as `{ id, email, role, status, createdAt, expiresAt, invitedBy: { displayName } }`, where `status` is `pending` or `awaiting_approval`; an item awaiting approval adds `claimedBy: { subject, provider, displayName, email, emailVerified }`. No answer contains a token or a link.

| Route                                       | Body                                                           | Answer                                                             |
| ------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------ |
| `GET /api/access/invitations`               | none                                                           | `{ invitations: [...] }`, newest first, open invitations only      |
| `POST /api/access/invitations`              | `{ email, role }`; `role` is optional and defaults to `viewer` | 201 with `{ invitation }`, once the email is sent                  |
| `POST /api/access/invitations/<id>/resend`  | none                                                           | `{ invitation }` with a new expiry; the earlier link stops working |
| `DELETE /api/access/invitations/<id>`       | none                                                           | `{ invitation }` with status `revoked`                             |
| `POST /api/access/invitations/<id>/approve` | `{ subject }`, the `claimedBy.subject` that was shown          | `{ invitation }` with status `accepted`                            |
| `POST /api/access/invitations/<id>/decline` | `{ subject }`                                                  | `{ invitation }` with status `declined`                            |

Sending and resending share one budget per administrator, and revoking, approving and declining another: 100 of each in 15 minutes, then 429 with `Retry-After: 900`. Unknown body keys, an email that is not exact, or an unknown role answer 400. A second invitation to an address that has one open, a full organization, or a claim that changed since it was shown answer 409. The organization's daily email limit answers 429. A provider failure answers 503 with code `invitation_email_unavailable`. When the Supabase database does not answer, or is not configured, the answer is 503 with code `invitation_store_unavailable` and `Retry-After: 5`.

`POST /auth/invitations/accept` takes `{ token }`, the value after `#t=` in the link, with the access token of the invitee's personal sign-in as a bearer token. It needs the personal session of that same issuer and subject; an organization session gets 403. The gateway reads the email and whether it is verified from Auth0 UserInfo, never from the request. It answers `{ status: "accepted", company }` when the person joined, `{ status: "member", company }` when the account already belongs to the organization (nothing changes), or `{ status: "awaiting_approval" }`. An unknown, used, expired or revoked token always gets 410 with "This invitation is no longer valid. Ask your administrator to send a new one." A removed identity gets 403 and the invitation stays open. The route is limited per profile like the routes above. The `/invite` page serves the sign-in page, which moves the token from the URL fragment into session storage and removes it from the address bar; the fragment never reaches the server or its logs.

## Requirements

- Node.js 22.23.4 or later and npm on the gateway host.
- Docker Engine, with the Docker CLI available to the gateway service account.
- A persistent, access-restricted directory for profile identity and session data.
- An HTTPS reverse proxy for a public deployment.
- PostgreSQL 14 or later for a production deployment (see [PostgreSQL](#postgresql)). Without it, the gateway keeps its state in files in the state directory. Either way, one gateway serves the state: one per state directory, and one per database.
- Network access to the configured Auth0 domain and from profile containers to the model providers, source hosts, trackers and applications users choose to assess.

The gateway needs permission to create containers and named volumes. Run it as a dedicated service account on a dedicated host. Profile containers do not receive the Docker socket, gateway credentials, gateway state directory or another profile's volume.

## Build and start

Run these commands from the repository root:

```sh
docker build -f Dockerfile.web -t threatlint-profile:local .
cd web
npm ci --omit=dev --ignore-scripts
```

Copy `.env.example` to `.env`, adjust the state directory for your host, and start with Node's environment-file support:

```sh
node --env-file=.env web-server.cjs
```

Alternatively, configure environment variables in your service manager or shell and run `npm run start:web`. The default origin is `https://app.threatlint.dev`. For example, in a POSIX shell:

```sh
export AUTH0_DOMAIN=threatlint.us.auth0.com
export AUTH0_CLIENT_ID=eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy
export AUTH0_AUDIENCE=https://threatlint.dev/api
export THREATLINT_WEB_ORIGIN=https://app.threatlint.dev
export THREATLINT_WEB_STATE_DIR=/var/lib/threatlint-web
export THREATLINT_PROFILE_IMAGE=threatlint-profile:local
export THREATLINT_PROFILE_NAMESPACE=threatlint-production
export THREATLINT_DATABASE_URL='postgres://threatlint:<password>@127.0.0.1:5432/threatlint'
```

Or in PowerShell:

```powershell
$env:AUTH0_DOMAIN = 'threatlint.us.auth0.com'
$env:AUTH0_CLIENT_ID = 'eysUAb8yPNapU4TXqRHpIfhSX4xC4Qqy'
$env:AUTH0_AUDIENCE = 'https://threatlint.dev/api'
$env:THREATLINT_WEB_ORIGIN = 'https://app.threatlint.dev'
$env:THREATLINT_WEB_STATE_DIR = 'C:\ProgramData\ThreatlintWeb'
$env:THREATLINT_PROFILE_IMAGE = 'threatlint-profile:local'
$env:THREATLINT_PROFILE_NAMESPACE = 'threatlint-production'
$env:THREATLINT_DATABASE_URL = 'postgres://threatlint:<password>@127.0.0.1:5432/threatlint'
```

Start the gateway in the configured environment:

```sh
npm run start:web
```

Auth0 controls which identities may sign in. Threatlint creates the durable profile on the first accepted federated sign-in. Do not add a client secret to the SPA environment.

The gateway binds to `127.0.0.1:3000` by default. Point the reverse proxy at that address and preserve the incoming Host header. The externally visible origin must match `THREATLINT_WEB_ORIGIN`, including the port when nonstandard. Forward WebSocket upgrades as well as HTTP requests. Pass the path on as the browser sent it: the gateway answers 400 to one with `..` or repeated slashes, or that hides a slash or a dot in an escape. Terminate TLS at the proxy and keep the backend listener off the public network.

The gateway accepts 100 sign-in attempts per client address in 15 minutes. Behind a reverse proxy every visitor has the proxy's address, so one visitor could use up the limit for everyone. Let the proxy overwrite `X-Real-IP` with the visitor's address, as the example below does, and set `THREATLINT_WEB_TRUST_PROXY=1` in the gateway's environment. The gateway reads the header only from a proxy on its own host. Do not set it when the proxy passes on an `X-Real-IP` that the visitor sent.

Two ServiceNow settings belong to the server and apply to every profile. `THREATLINT_SNOW_ISST_TABLE` names the concrete table of the Information Security tasks (ISST) that reports are uploaded to, such as `u_example_infosec_task`, for an instance on which Threatlint cannot find it by itself. `THREATLINT_SNOW_ALLOWED_HOSTS` lists, comma separated, the host names of ServiceNow instances outside `service-now.com`, such as `snow.contoso.example`. Set them in the gateway's environment: the gateway passes them on to every profile worker, in process and Docker mode alike. It passes a table name only when a worker accepts it (lowercase letters, digits and underscores, starting with a letter, and never `task`), and of the host list only the entries that are plain host names (at most 100); anything else is dropped. No ServiceNow credential is passed on: each profile keeps its own. A worker reads them when it starts, so restart the gateway after changing them.

Everybody who signs in gets a profile worker; there is no limit on how many run at once. A personal and a company profile of the same person each have their own. A worker without connected clients or background jobs is stopped after 15 minutes. Named volumes and saved settings remain intact. Signing out closes that session's connections while detached jobs continue. How many people can work at the same time depends on the server's memory: see [Profiles, memory and the size of the server](#profiles-memory-and-the-size-of-the-server). When a person's last worker could not be cleaned up, their next request receives HTTP 503 with a 30-second retry hint, so that two workers never use one profile.

Each worker runs up to **4** ServiceNow, DefectDojo, or SonarQube review sets at once, in any mix, sharing **4** review slots. The desktop app has 8 slots. That is a gap, not the aim: the number stays lower here until the memory that eight reviews need has been measured. Set `THREATLINT_REVIEW_SETS` (1–8) and `THREATLINT_REVIEW_SLOTS` (1–16) in the gateway's environment to change that for every worker it starts; the gateway refuses to start, naming the variable, when either is out of range. See [Review sets and shared limits](review-orchestration.md#review-sets-and-shared-limits).

Each profile may use **10 GB** of disk space, counted over its whole home volume. Set `THREATLINT_PROFILE_DISK_GB` (whole numbers, 1–1000) in the gateway's environment to change that for every worker it starts; the gateway refuses to start, naming the variable, when it is out of range. When a clone or checkout has no room, [copies of repositories](workbench.md#copies-of-repositories) that nobody uses are removed first, the least recently used one before the others. Only then are new clones and checkouts refused, also those of reviews and the copy that a runtime scan of a workspace makes, and a running one that would pass the limit is stopped and removed. Everything else goes on working. The person is told what to delete and that an administrator of the server can allow more. Like the memory limit of a container, it protects a computer that people share: the desktop app has no such limit. In both apps a clone or checkout is also refused or stopped when less than 2 GB of the disk is free (5 % on a disk smaller than 40 GB), and at most two repositories are cloned or checked out at once. It is not a quota of the file system: reports and tool caches are counted but never refused. A person can delete reports in the Workbench, and copies of repositories that were kept because they hold changes. The administrator of the server is needed only to raise the limit.

An nginx location, inside the HTTPS server block for `app.threatlint.dev`:

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 3600s;
}
```

[Binary uploads](web-vps-deployment.md#binary-uploads) need the second location of `deploy/nginx/threatlint-web.conf` as well. Without it a gateway with `THREATLINT_WEB_TRUST_PROXY=1` refuses them.

### Profiles, memory and the size of the server

In Docker mode each running profile may use a fixed amount of memory: `THREATLINT_PROFILE_MEMORY_GB`, a whole number from 2 to 16, by default `2`. The gateway refuses to start with any other value. The change applies to profiles that start after the gateway restarts.

The gateway does not limit how many people are signed in or work at once. You size the server for them: `THREATLINT_PROFILE_MEMORY_GB` for each person who works at the same time, and about 2 GB for the system, the gateway and its database. A profile counts from the person's first request until 15 minutes after the last one, and for as long as its reviews run. Most profiles use less than they may, so this is the safe size:

| Memory of the server | People at the same time, 2 GB each | People at the same time, 4 GB each |
| -------------------- | ---------------------------------- | ---------------------------------- |
| 8 GB                 | 3                                  | 1                                  |
| 16 GB                | 7                                  | 3                                  |
| 32 GB                | 15                                 | 7                                  |

When more people work than the memory is enough for, nobody is refused. The server gets slower, and once its memory runs out the system ends programs of a profile, or a whole Workbench with the reviews that run in it. It takes profiles before the gateway and the database. Whoever loses a Workbench gets a new one when they reload the page, and their saved settings and reports are still there. If this happens, add memory to the server.

`THREATLINT_MAX_PROFILES` limited the number of profiles in earlier versions. It has no effect any more, whatever its value, and the gateway says so in its log. You can remove it.

When many people sign in at the same moment, a few Workbenches start at a time: one for each processor of the server, at least 4 and at most 16. The others wait in line for as long as it takes, and the time limit of a start begins with its turn, so a start may take longer but does not fail because of the others. Whoever has a Workbench that runs never waits. When Docker gives no answer for 15 seconds, everybody in line is told to try again in a minute (HTTP 503).

Docker's default address pools are enough for about 30 networks, and each profile has one. When they are used up, the gateway gives a profile's network a subnet of 16 addresses in `10.208.0.0/12` and passes over those that the server is in itself. If something that your profiles must reach has an address in that range, give Docker larger [`default-address-pools`](https://docs.docker.com/engine/daemon/ipv4/) instead.

A profile gets no swap. One that needs more than its memory fails alone: the system ends one of its programs, or its whole Workbench with the reviews that run in it, while other profiles go on. If reviews end this way, or a rule check says that Semgrep was stopped, raise `THREATLINT_PROFILE_MEMORY_GB`, or lower `THREATLINT_REVIEW_SLOTS`. Raise the memory too before you raise the slots. Each profile may also use 2 processors and 512 processes and threads. In process mode, for development only, none of these limits apply.

## PostgreSQL

Set `THREATLINT_DATABASE_URL` to a `postgres://` URL to keep the gateway's state in PostgreSQL: the shared report library and the gateway's records (identities, organizations, company access and integration settings). Provision a dedicated role, database and schema with [`deploy/postgres/provision.sql`](https://github.com/Threatlint/threatlint/blob/main/deploy/postgres/README.md); the role needs no superuser, database-creation or role-creation rights. Bind PostgreSQL to loopback, or require TLS for a server on another host and give its CA certificate: `?sslmode=verify-full&sslrootcert=/etc/threatlint-web/postgres-ca.pem`, a file the gateway's service user can read. Node.js does not use the operating system's certificate store, so a CA installed there is not trusted; instead of `sslrootcert` you can set `NODE_EXTRA_CA_CERTS` to the CA file in the service environment. Percent-encode reserved characters in the password.

The URL is gateway-only. The gateway removes it from its own environment at startup and never passes it, or any PostgreSQL credential, to a profile worker. Workers have no database access: the gateway pulls their reports over the private worker connection and writes them itself.

At startup the gateway first takes the state directory's lock, then connects, takes the database's gateway lock and applies any missing schema migrations, one transaction each. Migrations only add tables, columns and indexes, so an older release with database support still runs against the migrated database. On the first start with a database, it imports the gateway records already on disk; the files stay where they were and are only compared with their imports at later starts. A database that cannot be reached yet (or is still locked by a gateway that just stopped) is retried with backoff for up to 5 minutes (`THREATLINT_DATABASE_WAIT_SECONDS`, default 300). If that time runs out, or a migration or import fails, the gateway prints the reason, never the URL or password, and exits with status 1.

Only one gateway may use a database (and schema): each gateway holds a PostgreSQL advisory lock on a connection of its own for as long as it runs, saves its records only on that connection, and a second gateway on the same database is refused with a message saying so. A gateway that loses that connection refuses changes until it has the lock back and has checked that no record changed meanwhile; if another gateway took the lock or changed a record, it logs why and exits with status 1, so it never serves or overwrites that gateway's changes. Several gateways behind a load balancer are not supported.

If a record file changed after its import, the next start with the database refuses to start and names the records, so an administrator chooses which copy to keep. That happens when the gateway ran from its files again (a rollback to a release without PostgreSQL support, or `THREATLINT_DATABASE_URL` unset), and when a file was restored from an older backup, with or without its file times: the gateway cannot tell those apart by itself. When only the files changed, and they are newer than the imported ones, the message gives a code that confirms the gateway ran from them: written into `documents-reimport` in the state directory, it makes the next start import them again. The code only applies to the database as it was when the start was refused. The [PostgreSQL runbook](https://github.com/Threatlint/threatlint/blob/main/deploy/postgres/README.md#files-changed-after-the-import) shows how.

Changes to the gateway's records (sign-ins, members and roles, integration settings) are saved to the database as soon as they are made. A sign-out, a role change and a member removal are answered only once the database has saved them, after up to 5 seconds of saving and retrying; if it has not confirmed a role change or a member removal by then, the answer is 503 (`"code": "database_unavailable"`) saying that the change is in effect on this gateway but not saved yet. A sign-out, including an administrator removing themselves, is answered as done even then, with `"saved": false` and that message as `"warning"`: the session is ended and the cookie cleared either way, and the browser must go on to end the sign-in at Auth0, which it does only after a successful answer. Such a change is not taken back: the session stays ended, the new role applies and a removed member stays removed on this gateway, and the gateway keeps saving it in the background; only a restart before it is saved undoes it. A new member's role is saved before Auth0 is asked to add them, so with the database not confirming it the member is not added at all. Other changes are answered right away and saved behind the answer. While the connection holding the database lock is lost, or saving fails, or a change has waited 15 seconds without being saved, the gateway refuses further changes with 503 and changes nothing, and retries the save in the background; a PostgreSQL restart or crash ends that connection, so the first change after it is already refused. A database that stops answering altogether is noticed within about 7 seconds: the gateway checks the lock connection every 2 seconds, and while a save runs on it, it asks PostgreSQL on a connection kept for that check alone (opened when the lock is taken) whether the lock is still held, so neither a large save over a slow link nor other traffic on the gateway's connection pool delays a check or cuts a save short. A database that refuses new connections (its connection limit reached by other clients) does not count as a lost lock: such a check is inconclusive, and the save's time limit still applies. A save has a time limit of 35 seconds plus a second for every 16 KB it sends (about 8 minutes for the largest record, about 7 MB of integration settings), after which it is tried again on a new connection. The gateway uses at most 11 database connections. A change accepted before an outage shows is held in memory until the database is back; if the gateway is stopped before then, it keeps trying for up to 75 seconds whatever the database does, then logs `NOT SAVED:` with the records that were lost and exits with status 1, inside the service's 90-second stop timeout. A crash in that window loses them without a message. The [PostgreSQL runbook](https://github.com/Threatlint/threatlint/blob/main/deploy/postgres/README.md#changes-while-the-database-is-unavailable) gives the exact times and the link speeds they assume.

`GET /healthz` adds `database` (`ok`, or `unavailable` when the database does not answer or the gateway has lost its database lock or been superseded by another gateway) and `documents` (`ok`, or `retrying` while a gateway record waits to be saved again) and answers 503 with `"status": "degraded"` when either is not `ok`. Without a database it answers `{"status":"ok"}` as before.

Back up the database (`pg_dump --format=custom`) together with the state directory: integration settings in the database are encrypted with key files that stay in the state directory. The [PostgreSQL runbook](https://github.com/Threatlint/threatlint/blob/main/deploy/postgres/README.md) has the provisioning, backup, restore and password-rotation steps.

## Count the organizations

`web/organizations-count.cjs` prints how many organizations the gateway has and how much each is used: members with a saved role and how they sign in, administrators, people removed, shared reports with the date of the latest, and whether it has integration records (deleted ones included). One line has the shared reports of organizations that are not in the gateway's own list, such as [those in Supabase](#organizations-in-supabase), as far as the gateway keeps them itself. It reads the gateway's own records, from PostgreSQL when `THREATLINT_DATABASE_URL` is set and from the state directory otherwise. It takes no lock, applies no migration and writes nothing, so it can run while the gateway serves.

Run it on the server with the gateway's environment, as the service user and with the file system read-only:

```sh
sudo systemd-run --quiet --pipe --wait --uid=threatlint-web --gid=threatlint-web \
  --property=EnvironmentFile=/etc/threatlint-web/web.env --property=ProtectSystem=strict \
  /usr/bin/env node /opt/threatlint/current/web/organizations-count.cjs
```

The output holds numbers and dates only: no person, email address or organization name. Add `--names` to show each organization's web address (`/c/<slug>/`). A line that starts with `CHECK:` names something to look at, such as an organization without an administrator who signs in with GitHub. The numbers are what this gateway saved, not checked against Auth0 or Supabase: an organization or a member removed only there still counts. Organizations this gateway never saw, people who never opened the organization, and open invitations are not counted.

### Set organizations aside

A gateway with [organizations in Supabase](#organizations-in-supabase) does not start while it has organizations of Auth0. Ask their members first. If nobody needs them any more, take them out of its list. This deletes nothing, and you can put them back.

While they are set aside, nobody can open the workspaces that people have in them. That includes reports that never reached the shared library, which the count does not show: it copies them only from a Workbench that runs. Personal workspaces are not touched.

These steps are for a gateway that keeps its state in files. With [PostgreSQL](#postgresql) the list is in the database, and only organizations of `THREATLINT_COMPANIES_FILE` can be set aside so far.

1. Copy the gateway's environment file to a folder that only root can read. The way back needs its lines.
2. Stop the gateway. While it runs, it can write the list again.
3. In `THREATLINT_WEB_STATE_DIR`, rename `organizations.json`, for example to `organizations.json.auth0`. If there is none, all organizations come from the file of `THREATLINT_COMPANIES_FILE`, and the next step is enough. Leave every other file as it is, `identities.json` above all: it says which workspace is whose.
4. Set `THREATLINT_COMPANIES_FILE` to nothing, together with the settings of [Organizations in Supabase](#organizations-in-supabase).
5. Count again. The first line must say 0. The reports of the organizations that were set aside are then in the line of those that are not in the list. A line like `CHECK: 2 saved member list(s) belong to no organization in the list` is right then: they are those of the organizations that were set aside.
6. Start the gateway.

To put them back, stop the gateway, rename the file back, put back the settings that you changed, and start it. Take only those lines from the copy, not the whole file: an update of the server may have changed others since. If there is a new `organizations.json` by then, give it another name first: the gateway wrote it while it ran with `auth0`, and finds the organizations in it again when their members sign in. Keep the organizations in Auth0, and the Supabase project of their invitations, for as long as you may want to go back.

## Shared findings and reports

This section is about a gateway with organizations of Auth0, and about personal profiles. With [organizations in Supabase](#organizations-in-supabase), [the reports of an organization](#the-reports-of-an-organization) are in the team library's project, and only what it says there is different.

In a company, every finished report of every member is published to that company's report library. The **Findings** page and its **Report library** then list the findings and reports of the whole company, not only your own. Each report shows its owner; your own are marked **Yours**, and **Only mine** narrows the lists to them. Members of another company, and personal sign-ins, never see them. A personal profile has a library of its own that only its owner sees.

**Times found** counts in how many of the company's reports a finding is, whoever made them, and never counts another company's. It goes down when a report is deleted. See [Times found](reports.md#times-found). **Metrics** in the web app counts your own Workbench's reports only.

The gateway prepares two reports and four files at a time for organizations, and as many for personal libraries, and tells who waits longer than 30 seconds to try again. While somebody's own Workbench is asked for a report that the library does not have yet, no place is taken. Each person can have three on their way at a time. How fast somebody reads takes nothing from anybody else: an answer of 256 KiB or more is sent from a file in `library-answers/` in the state directory, which has no name while it is sent and is gone afterwards. These files take at most 8 GiB, and leave at least 1 GB of the disk free, or 5 percent of a disk smaller than 20 GB: less than clones leave, so clones that fill the disk close no report. A transfer that takes nothing for a minute, or that needs more than 30 minutes, is given up. A report whose Markdown would take more than 64 MiB on the page is not shown there; its files can be downloaded.

What is shared: each report's title, agent, source, creation time, summary, quality result, ServiceNow upload outcome and findings (severity, confidence, disposition, rule, location, evidence and the finding text), with its Markdown, PDF and Word files. A repository path is reduced to its folder name. Reports of AVIT batch reviews stay in ServiceNow and are never published.

How reports arrive: the gateway reads new and changed reports from a member's running Workbench when that member opens the library (at most every 3 seconds; a request inside those 3 seconds answers at once and the gateway reads the Workbench again when they are over), every minute while the Workbench runs, and once more before an idle Workbench is stopped. A request for a report the library does not hold yet, such as **View findings** right after a scan import, reads that member's Workbench at once (at most every 2 seconds), so a report that was just saved shows up within a few seconds. While one of the member's reports is being uploaded to ServiceNow (for up to ten minutes), each library request of that member waits a few seconds at most for a fresh read (one every 2 seconds), so the answer that follows the end of an upload shows its outcome. A colleague's new report appears within about a minute. The minute-by-minute pass reads up to three members' Workbenches at a time and spends at most about two minutes on one member. A Workbench still being read when the next minute comes keeps its place without holding up the others, so one slow Workbench delays only its own reports (three slow ones at once would delay everyone's by up to two minutes). A report whose Workbench does not answer is tried again by the next pass, then after one minute, doubling up to an hour. The gateway never starts a Workbench to do so: a report still in a stopped Workbench appears the next time its owner signs in. The gateway takes the owner and company from the owner's verified session, never from the report. Reports from before the library existed are published the first time their owner's Workbench runs.

Reports that are not published: a report with more than 5,000 findings, more than 16 MiB of findings text, or a Markdown file over 32 MiB is not published (a PDF or Word file over 32 MiB is left out and the report is published without it), and neither is a report that would take its owner or company past a library quota. Each member may keep up to 2 GiB of stored report data in the library, and each company (or personal library) up to 20 GiB; deleted reports do not count. How many reports and findings that is does not matter. Stored data is a report's Markdown, PDF and Word files plus the text the library keeps for it: its findings with their text and evidence, summary, quality notes and upload outcome. Such a report stays in its owner's own Workbench, and the **Report library** tells its owner (only its owner) which reports were not published or not updated, and why. A new version of a report the library already lists is refused only for what it adds: one that adds no findings and grows the report by at most 64 KiB, such as a new ServiceNow upload outcome, may take its owner or company up to a sixteenth past the stored-data quota (and, without PostgreSQL, past the memory bounds below), so the outcome of an upload still reaches the library of a member at their quota, and a version that does not grow the report is never refused. When a new version is refused anyway, or cannot be read yet, the library keeps listing the earlier version and the notice says the report was not updated in the shared library, and why. A report refused for its size is not read again until it changes. A report over a quota is tried again after ten minutes, or as soon as a report of that library is deleted. A report that does not fit the quota holds up only itself, so smaller reports after it are still published (the gateway then tries at most five new reports of that member per pass until the ten minutes are over or a report is deleted). A ServiceNow upload outcome keeps the warnings of its records first (what a record's later step, such as its one-page summary, failed with), then their links and messages, up to 8,000 characters in all; records past that show their number, state and warning only, and the **Report library** shows a record's warning under the upload whenever the upload's own line is too long to say what failed.

Who can delete: the owner, unless their role is viewer, and any administrator or analyst. Deleting removes the report and its findings for every member and is not undone by the next sync. When the owner deletes it, the copy in their own Workbench is deleted too; another member's delete leaves the owner's copy in place but unpublished. A report of a member who has left the company stays in the library until an administrator or analyst deletes it.

Without PostgreSQL, the library is kept in files under `library/` in the state directory, one folder per company with hashed names. The gateway keeps what the lists need of recently used companies in memory (titles, upload outcomes and finding details, without finding text, summaries or quality notes) up to an estimated 512 MiB (about half of that in practice), and reads a company's files again when it is next needed. One company's library may take at most about 128 MiB of that estimate (about 100,000 typical findings), so four companies of that size stay in memory together, and in a company one member's reports at most about half of it (about 50,000 typical findings), so no single member can fill it for everyone; a personal library has one member, who may use all of it. A report past either bound is not published, and its owner is told why. Use PostgreSQL for companies whose library holds more than about 100,000 findings. A deleted report keeps only its id and owner, so that it is not published again.

## What is saved to a profile

Model selections and other non-secret preferences are saved on the server, so signing into the same account restores them on another browser. ServiceNow, Semgrep, Azure DevOps and GitHub settings use the account's own Threatlint configuration directory. Reports, repository history, conversations and dashboards use the account's Workbench directory. The application does not import the gateway host's desktop credentials or an earlier visitor's browser preferences.

Guided or Advanced Experience is saved separately in each profile's `ui-preferences.json`. Every role can change this personal display preference without changing company settings. Desktop keeps the same preference in its local user store across restarts.

Provider API keys entered for a review retain the existing Workbench behavior: they stay in memory for the browser session. They are not saved as ordinary model preferences. Legacy scanner and integration settings remain in the profile's private volume. Connections saved through **Settings > Integrations** use the gateway's encrypted personal or organization management store; organization connections and their tracked issues are shared according to role. Ticket triage and Metrics for GitHub Issues, Jira and Azure Boards run in the member's profile, which cannot read that store: before each such request (including MCP requests) the gateway hands the profile the organization's default, else first, enabled connection of each of those providers over the private worker transport. The profile keeps them in memory only and replaces them on every hand-off. Saved secrets are not returned by settings reads. Protect gateway state and profile-volume backups as sensitive data.

The same views remain available for reviewing code, running security agents, finding triage, importing scanner results, scanning an application, exporting reports, asking questions, working with dashboards and using Sidekick. Actions execute on the server in the account's container. Repository folders, local model URLs and application URLs refer to that container's environment. A remote web app cannot directly browse a visitor's laptop or reuse its CLI sign-ins.

The base image supplies Node.js, Python, Git, ripgrep, file inspection, the Threatlint CLI, PDF export support and Semgrep **1.186.0**. Semgrep runs in its own Python environment so scanner dependencies do not change Threatlint's runtime. Its [published release metadata](https://pypi.org/project/semgrep/1.186.0/) supports Python 3.10 or later and provides Linux wheels for Python 3.11 on amd64 and arm64; Debian Bookworm meets the wheel's glibc requirement. The image build checks `semgrep --version` and a bare `threatlint` (which builds the full parser, so every command's module must import) as its unprivileged runtime user without signing in or scanning remote code.

The image also includes pinned [Codex CLI 0.179.0](https://github.com/openai/codex), [Claude Code 2.1.358](https://code.claude.com/docs/en/setup#install-with-npm), [AWS CLI 2.42.1](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and [GitHub CLI 2.105.0](https://github.com/cli/cli/releases/tag/v2.105.0). A separate build stage verifies the npm package archives against their upstream SHA-512 integrity, verifies the GitHub binary against the release's SHA-256 checksum, and runs a checksum-pinned official AWS installer with package-signature verification enabled. The final image checks each CLI's version as the runtime user. Download/install helpers remain in the build stage. CLI binaries are root-owned on the read-only application filesystem; Claude's update paths and GitHub update notifications are disabled, and tool changes are delivered by rebuilding the image.

Hosted profiles cannot read AWS Parameter Store: a connect sub-card answers that it is available in the desktop app, so enter the secret instead. CLI-backed model providers still require credentials provisioned separately inside each profile. The visitor's laptop sign-ins are not available to the server. Do not bake personal tokens into the image or pass host cloud credentials to all users. Semgrep platform access and licensed engines likewise require the account's own configured token and entitlement; including the Community Edition CLI does not grant them. An image build or version check does not verify a particular account's login, service permissions or model entitlement.

Codex is the exception: each user signs Codex in from **Settings → General** (**My sign-in**, **Codex**, **Sign in to Codex**). The Workbench runs `codex login --device-auth` in the user's profile runtime and shows the auth.openai.com address and one-time code it prints; the user approves the code with their ChatGPT account in their own browser. The Codex sign-in is stored on the profile volume, in `.codex/auth.json`, so anyone who can read profile volumes or their backups can read it. Device code login must be turned on in the account's ChatGPT security settings, or by a workspace admin for workspace accounts. Profile networks need egress to auth.openai.com. Starting a sign-in signs out the profile's earlier Codex login, and a sign-in waits until no review, review set or agent job is running in the profile, while a Codex review is refused during a sign-in.

Most runtime authentication modes use ordinary HTTP requests and remain available, including tokens, Basic auth, OAuth, cookies and imported browser-state cookies. **Manual browser sign-in for SSO/MFA is not available in this server image**: the desktop implementation opens a headed Playwright browser, while the production install omits Playwright and provides no remote display to the visitor. Installing Chromium alone does not supply that interaction. CLI DAST workflows that start target containers require a separate isolated execution service; profile workers deliberately have no Docker socket access. These workflows are not available with the same capabilities as the desktop in the current deployment.

## Isolation and persistence

Profile workers run as uid 1000, without added Linux capabilities or elevated privileges, with a read-only application filesystem. Their home volume and temporary filesystem are writable. Each worker has its own network bridge, process environment, CLI configuration, in-memory caches, sockets and running jobs. The gateway's per-launch worker secret is delivered over stdin. Browser state is namespaced by account. Web profiles save integration credentials to their own volume and bypass the shared OS keyring.

A worker's answers cannot act as the person whose worker it is:

- The gateway serves the page and all its files (`web/lib/routes/page-files.cjs`). A worker receives only the page's own requests below `/api/` and its WebSocket. The gateway answers 404 to anything else, such as an `/api/` address that a page loads as a script, a style or a frame.
- A worker's answer runs no script when a browser opens it: its `Content-Security-Policy` is `default-src 'none'; sandbox allow-downloads; frame-ancestors 'none'`, which still allows downloads.
- A worker cannot send the browser to another address. The gateway answers 502 in place of a redirect, and of any status that is not a normal answer.
- Of a worker's answer headers the browser gets only those that describe the content: type, length, range, file name, `ETag` and `Last-Modified`. All others are the gateway's own, so a worker can give the browser or a reverse proxy no instruction.
- Of a request's headers the worker gets only what the API needs: the type, length and encoding of the body, `Accept`, the MCP session and version, the range and version of a download, and the handshake of a WebSocket. Cookies, tokens, addresses and the headers of the connection itself stay at the gateway.
- An odd request, or an answer that a worker breaks off or that cannot be sent on, ends that one request. The gateway goes on for everybody else. It also goes on when a database connection breaks in the middle of a change, which then fails and is rolled back, and when the system has no room for one more connection.
- A connection that has ended keeps nothing: when the browser leaves, the request to the worker ends too. A WebSocket that is refused, or that the browser closes, is gone after at most 5 seconds. One whose computer lost the network is gone after about a minute and a half, when it has not answered the worker's pings. A worker has 30 seconds to accept one; otherwise the browser gets 502. A request has no such limit, because a report can take long.
- A profile can have 32 WebSockets at a time, one for each open tab. The gateway answers 429 to one more, so one person cannot use up the connections for everybody. A tab over the limit connects once another one is closed.
- Open connections do not keep the gateway from stopping: it closes them all, then saves its records.
- The page refuses an address that an ID in a worker's answer would turn into another one (`..` in the path), so a click on a run or a job cannot change something else.

The page loads before the worker has started. When the worker cannot start, for example because every place is in use, the page says why. Reload it to try again. The page may connect only to the web app's own host and the Auth0 tenant (`connect-src`).

Container isolation is required for a shared deployment. The Workbench intentionally handles source repositories, external tools and application targets; a process with a different `HOME` directory does not provide a filesystem security boundary. Restrict profile-container network egress according to the networks and destinations your deployment is allowed to assess.

A server that a member types is refused when it resolves to a private network: a repository to clone, a source, tracker or scanner connection, a model server, and the target of a runtime scan, even with its private-network option on. Set `THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1` in the gateway's environment only when every member may reach that network. Loopback and link-local addresses, such as the cloud metadata address, stay refused for these, except a model server on the worker's own loopback.

Keep the gateway state directory and every named profile volume across restarts and upgrades. Do not prune these volumes as disposable containers. Repository checkouts use `/home/threatlint/tmp` in the persistent home volume; `/tmp` remains disposable. [Copies of repositories](workbench.md#copies-of-repositories) go after each review and are fetched again at the same commit when somebody needs them, so a saved workspace works on without its files. When a worker's container starts, it first removes what a killed one left there: the checkouts and temporary files of reviews that were cut off, unfinished removals and fetches, and clones that no saved workspace uses. The workspace of such a review disappears from the list unless a report was saved in it. A worker in process mode (development) removes nothing, because an earlier one may still be running.

Back up the profile identity/session directory, the PostgreSQL database (when configured) and profile volumes together, stop the gateway before restoration or migration, and recreate workers from the matching image. An exclusive state lock prevents two gateways from writing the same state directory. Preserve `THREATLINT_PROFILE_NAMESPACE` when moving hosts or changing the absolute state-directory path: the namespace determines named profile-volume identities. If this setting is omitted, its default is the first 12 hexadecimal characters of SHA-256 of the resolved absolute state-directory path. Record that default before a move and explicitly configure the same value on the destination; changing it selects different, initially empty profile volumes. The example above sets a stable explicit namespace to simplify migration. Namespace values use lowercase letters, digits and hyphens, start with a letter or digit, and contain at most 40 characters.

Each namespace must belong exclusively to one gateway on a Docker host, including when gateways use different state directories. Before admitting its first profile, a gateway removes orphaned containers and networks with its exact namespace and profile-ID naming pattern; volumes and unrelated resources remain intact. Failed inventory or uncertain cleanup blocks new admission until recovery can be confirmed.
