# Deploy Threatlint at app.threatlint.dev

This guide deploys the gateway from `main` on the existing Spaceship Linux VPS, with Docker profile workers, persistent storage, nginx and a Let's Encrypt certificate. It leaves the marketing website at `threatlint.dev` on its Spaceship hosting.

## Select the runtime

First inspect the Spaceship account for an existing VPS and confirm administrative access to it. These instructions do not require purchasing a new product. Spaceship VPS provides system-level access to install software and configure services. [VPS access documentation](https://www.spaceship.com/en-GB/knowledgebase/how-to-access-vps/).

The current shared-hosting plan supports managed Node applications, but its shared-account policy prohibits standalone daemons. It cannot provide the Docker Engine, bridges and per-profile volumes required by this deployment. Do not upload the application into the marketing site's FTPS document root or switch the public app to development process mode. [Node hosting guide](https://www.spaceship.com/knowledgebase/setup-nodejs-application-spaceship-hosting/), [shared-hosting policy](https://www.spaceship.com/legal/hosting-aup/).

Use an Ubuntu server with Node.js **22.23.4 or later** on the 22 LTS line (earlier 22.x releases are affected by CVE-2026-111497), npm **12.2.3**, Docker Engine and Git. Install Node from its [official distribution](https://nodejs.org/en/download) and Docker using the [official Ubuntu instructions](https://docs.docker.com/engine/install/ubuntu/). Install the reverse proxy and certificate client:

```sh
sudo apt-get update
sudo apt-get install -y git nginx certbot ca-certificates
node --version
npm --version
sudo docker info
```

Ensure the Node executable is available in `/usr/local/bin` or `/usr/bin`, which are in the service's PATH. Allow inbound ports 80 and 443; keep port 3000 and profile-worker ports bound to loopback. Retain your administrative access path when changing firewall rules. Size the host for the people who work at the same time: each of them needs up to `THREATLINT_PROFILE_MEMORY_GB` of memory (2 GB by default), and the system, the gateway and its database need about 2 GB more. The gateway refuses nobody when that is not enough, so add memory as more people come. See [Profiles, memory and the size of the server](web-app.md#profiles-memory-and-the-size-of-the-server). Each profile may also use 10 GB of disk space (`THREATLINT_PROFILE_DISK_GB`), and profiles keep their volumes when their workers stop, so size the disk for all profiles, not only the active ones.

## Install the release and service

Create the dedicated gateway service account and clone the requested branch:

```sh
sudo useradd --system --create-home --home-dir /var/lib/threatlint-web --shell /usr/sbin/nologin threatlint-web
sudo usermod -aG docker threatlint-web
sudo mkdir -p /opt/threatlint
sudo git clone --branch main --single-branch https://github.com/Threatlint/threatlint.git /opt/threatlint/current
sudo npm --prefix /opt/threatlint/current/web ci --omit=dev --ignore-scripts
sudo docker build -f /opt/threatlint/current/Dockerfile.web -t threatlint-profile:local /opt/threatlint/current
```

If the account or checkout already exists, inspect and reuse it rather than recreating it. Docker-group membership gives the gateway administrative control over Docker on this host. Use a dedicated VPS service account; profile containers receive neither the Docker socket nor that group access.

The profile image includes its own Python environment, Threatlint CLI, PDF export, Git, Semgrep, Codex, Claude Code, AWS CLI and GitHub CLI. Configure each profile's credentials before using connected workflows. Codex signs in with a device code from **Settings > Sign in to Codex**, which needs egress from profile networks to auth.openai.com. A manual browser sign-in window is unavailable through the remote web app; use the supported token, cookie or browser-state inputs instead. See the [tool availability notes](web-app.md#what-is-saved-to-a-profile).

Install the environment file, then edit it for the server:

```sh
sudo install -d -o root -g threatlint-web -m 0750 /etc/threatlint-web
sudo install -o root -g threatlint-web -m 0640 /opt/threatlint/current/web/.env.example /etc/threatlint-web/web.env
sudoedit /etc/threatlint-web/web.env
```

Set these deployment values; keep the supplied Auth0 domain and client ID:

```dotenv
THREATLINT_WEB_ORIGIN=https://app.threatlint.dev
AUTH0_AUDIENCE=https://threatlint.dev/api
THREATLINT_WEB_STATE_DIR=/var/lib/threatlint-web
THREATLINT_PROFILE_MODE=docker
THREATLINT_PROFILE_IMAGE=threatlint-profile:local
THREATLINT_PROFILE_NAMESPACE=threatlint-production
THREATLINT_PROFILE_MEMORY_GB=2
THREATLINT_WEB_HOST=127.0.0.1
THREATLINT_WEB_TRUST_PROXY=1
PORT=3000
THREATLINT_DATABASE_URL=postgres://threatlint:<password>@127.0.0.1:5432/threatlint
```

With 2 GB for a profile, an 8 GB server is enough for three people who work at the same time. An older `web.env` may still have `THREATLINT_MAX_PROFILES`: it has no effect any more, and you can remove it. Keep the namespace stable across updates and migrations. Do not put integration credentials or an Auth0 client secret in the profile image.

For company entry points, create the service-owned registry only after creating the corresponding Auth0 Organizations and adding their members:

```sh
sudo install -o root -g threatlint-web -m 0640 /opt/threatlint/current/web/companies.example.json /etc/threatlint-web/companies.json
sudoedit /etc/threatlint-web/companies.json
```

Replace every example organization ID with a real tenant Organization ID. Then set `THREATLINT_COMPANIES_FILE=/etc/threatlint-web/companies.json` in `web.env`. Leave it unset for personal-only sign-in. See [company configuration and membership](web-app.md#company-sign-in).

Set up PostgreSQL on the same host before the first start. It holds the shared findings and reports of each company and the gateway's records. Follow [`deploy/postgres/README.md`](../deploy/postgres/README.md): install it bound to loopback, run `provision.sql`, set the role's password with `\password`, put that password in `THREATLINT_DATABASE_URL` above, and add the drop-in that starts the gateway after PostgreSQL. In short:

```sh
sudo apt-get install -y postgresql
sudo -u postgres psql --no-psqlrc --set ON_ERROR_STOP=1 --file /opt/threatlint/current/deploy/postgres/provision.sql
sudo -u postgres psql --no-psqlrc -c '\password threatlint'
sudoedit /etc/threatlint-web/web.env
sudo systemctl edit threatlint-web   # [Unit] Wants=postgresql.service and After=postgresql.service
```

The gateway alone uses the URL; it removes it from its environment at startup and never gives it to a profile worker. On an existing deployment, the first start with the URL imports the gateway records from `/var/lib/threatlint-web` into the database and leaves the files in place. Leaving the URL unset keeps all state in files, as before. Once the database holds the records, do not unset the URL again: a gateway run from the files would serve them as they were at the import, without the changes made since (see [files changed after the import](../deploy/postgres/README.md#files-changed-after-the-import)). If PostgreSQL is not up yet when the gateway starts, the gateway waits for it for up to 5 minutes before it exits.

To keep the database in a Supabase project instead, follow [A Supabase database](../deploy/postgres/README.md#a-supabase-database):

- Use the model of `provision.sql`: a dedicated `threatlint` role that owns a `threatlint` schema in the project's `postgres` database. Never put the tables in `public`, and never add the schema to the Data API's Exposed schemas.
- Run `REVOKE ALL ON SCHEMA threatlint FROM PUBLIC, anon, authenticated`.
- Set `statement_timeout = '30s'` and `search_path = threatlint` on the role, because Supavisor drops the timeout the gateway sends.
- Point `THREATLINT_DATABASE_URL` at the session pooler (port 5432, user `threatlint.<project ref>`) or at the direct host (IPv6, or the IPv4 add-on). Use `sslmode=verify-full` with the project's CA certificate.
- Never use port 6543. Neither the transaction pooler nor the dedicated PgBouncer keeps the gateway's session locks.
- Set the pool size to at least 2 × 11 connections plus headroom.

This is separate from the desktop team library in Supabase ([deploy/supabase/README.md](../deploy/supabase/README.md)), which needs no gateway.

Install and start the service:

```sh
sudo install -o root -g root -m 0644 /opt/threatlint/current/deploy/threatlint-web.service /etc/systemd/system/threatlint-web.service
sudo systemctl daemon-reload
sudo systemctl enable --now threatlint-web
sudo systemctl status threatlint-web --no-pager
curl --fail --header 'Host: app.threatlint.dev' http://127.0.0.1:3000/healthz
```

With a database configured, `/healthz` answers `{"status":"ok","database":"ok","documents":"ok"}`; a 503 with `"database":"unavailable"` means the gateway cannot reach PostgreSQL. The unit runs the gateway on the host with Docker CLI access, and with `LimitCORE=0`: a crash writes no memory, which can hold keys, to the disk. `TasksMax=infinity` is there because each running profile has a Docker client in the unit. The application runs each user's Workbench in its own restricted container. Gateway state is stored in `/var/lib/threatlint-web`; profile data remains in named Docker volumes. Logs are available through `journalctl -u threatlint-web`.

Then install the units of the [server cleanup](#server-cleanup-every-other-day), which removes old images, unused build cache, and old copies of repositories.

## Configure DNS and HTTPS

In Spaceship Advanced DNS, add an **A** record with host **`app`** and the chosen VPS's public IPv4 address. Add an AAAA record only if that server's public IPv6 connectivity is configured and tested. Preserve apex, `www`, mail and other existing records. An existing conflicting `app` record must be reviewed before replacement. [Spaceship DNS record guide](https://www.spaceship.com/knowledgebase/dns-records-types/).

Install the HTTP-only ACME configuration. Back up an existing vhost for this same hostname before replacing it; do not modify unrelated website configurations.

```sh
sudo mkdir -p /var/www/letsencrypt
sudo install -o root -g root -m 0644 /opt/threatlint/current/deploy/nginx/threatlint-web.http.conf /etc/nginx/sites-available/threatlint-web
sudo ln -s /etc/nginx/sites-available/threatlint-web /etc/nginx/sites-enabled/threatlint-web
sudo install -o root -g root -m 0644 /opt/threatlint/current/deploy/nginx/default-server.conf /etc/nginx/sites-available/threatlint-default
sudo ln -sf /etc/nginx/sites-available/threatlint-default /etc/nginx/sites-enabled/threatlint-default
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t
sudo systemctl reload nginx
```

After the `app` record resolves to this VPS, obtain the certificate. Replace `YOUR_MONITORED_EMAIL` with the certificate owner's monitored email address:

```sh
sudo certbot certonly --webroot -w /var/www/letsencrypt -d app.threatlint.dev --email YOUR_MONITORED_EMAIL --agree-tos
sudo install -o root -g root -m 0644 /opt/threatlint/current/deploy/nginx/threatlint-web.conf /etc/nginx/sites-available/threatlint-web
sudo nginx -t
sudo systemctl reload nginx
sudo install -d -o root -g root -m 0755 /etc/letsencrypt/renewal-hooks/deploy
sudo install -o root -g root -m 0750 /opt/threatlint/current/deploy/renewal-reload-nginx.sh /etc/letsencrypt/renewal-hooks/deploy/threatlint-nginx
sudo systemctl enable --now certbot.timer
sudo certbot renew --dry-run
```

The final vhost forwards HTTP and WebSockets, redirects ordinary HTTP traffic to HTTPS and keeps the ACME webroot available for renewals. Its access log records paths without OAuth callback query strings. The renewal hook checks nginx configuration and reloads renewed certificates.

nginx has a limit of its own for the whole site: `worker_connections` in `/etc/nginx/nginx.conf`, 768 for each nginx process on Ubuntu. Each open tab keeps two connections, one to the browser and one to the gateway. For several hundred people, raise `worker_connections`, for example to `8192`, and set `worker_rlimit_nofile` in the same file to twice that number. Then run `sudo nginx -t` and `sudo systemctl reload nginx`.

See [nginx WebSocket proxying](https://nginx.org/en/docs/http/websocket.html) and [Certbot webroot and renewal documentation](https://eff-certbot.readthedocs.io/en/stable/using.html#webroot).

## Configure invitation email

Administrators invite members by email ([invite members](web-app.md#invite-members)). The gateway sends these emails through Resend from `support@threatlint.dev`. Without a key, the app runs but nobody can be invited.

1. In Resend, add the `threatlint.dev` domain. Its **Records** tab lists the DNS records to publish. Copy each one exactly as Resend shows it.
2. In Spaceship Advanced DNS, first note the records that exist now, then add Resend's records:
   - **SPF.** Resend's SPF record is a TXT record with `include:` for its sending service, normally on its Return-Path subdomain (`send` by default) with an MX record beside it. A name can have only one SPF record: if a `v=spf1` TXT record already exists at that name, add Resend's `include:` to it instead of publishing a second one.
   - **DKIM.** Add the TXT record (`resend._domainkey`) with the public key Resend shows.
   - **DMARC.** If `_dmarc` has no record yet, add a TXT record `_dmarc` with `v=DMARC1; p=none; rua=mailto:<a mailbox you read>`. Start with `p=none` and move to `quarantine` or `reject` only after the reports show that all legitimate mail passes.
   - **Keep the rest.** Do not change the existing MX records for `threatlint.dev`, which receive mail for support@threatlint.dev, or any apex, `www` or `app` record.
3. Choose **Verify** in Resend and wait until the domain shows as verified. DNS changes can take time to appear.
4. Create a Resend API key with sending access only, restricted to `threatlint.dev`.
5. Add the key to the gateway's environment file and restart it:

```sh
sudoedit /etc/threatlint-web/web.env
sudo systemctl restart threatlint-web
```

```dotenv
THREATLINT_MAIL_API_KEY=<the Resend sending key>
# Optional: where replies go. Use a mailbox someone reads.
THREATLINT_MAIL_REPLY_TO=support@threatlint.dev
```

The key stays in `web.env`, readable only by root and the service group. Never put it in the repository, the profile image, the browser or a profile worker. A Reply-To or sender set without the key stops the gateway at startup, and `journalctl -u threatlint-web` names the setting. To check, send an invitation to a mailbox you control and confirm it arrives from `Threatlint <support@threatlint.dev>` with the subject "Threatlint: Invitation to join {organization}", and that the message headers show SPF, DKIM and DMARC as passed.

## Store invitations in Supabase

Invitations and organization creation also need the team library's Supabase project ([invitations and organizations in Supabase](web-app.md#invitations-and-organizations-in-supabase)). Without it the app runs, but nobody can be invited and nobody can create an organization. Skip this part when the gateway [shares the organizations of the desktop app](web-app.md#organizations-in-supabase): it does not start with the project's secret key then.

1. Apply `deploy/supabase/migrations/0001_threatlint_shared_library.sql` and then `0002_threatlint_gateway_directory.sql` to the project, as [deploy/supabase/README.md](../deploy/supabase/README.md) describes in step 1, and run its checks.
2. Generate the encryption key on a trusted machine:

```sh
openssl rand -base64 32
```

3. Add the project and both keys to the gateway's environment file and restart it:

```sh
sudoedit /etc/threatlint-web/web.env
sudo systemctl restart threatlint-web
```

```dotenv
THREATLINT_SUPABASE_URL=https://<project ref>.supabase.co
THREATLINT_SUPABASE_SECRET_KEY=<the project's sb_secret_ key>
THREATLINT_SUPABASE_ENCRYPTION_KEY=<the 32-byte base64 key>
```

4. Store a copy of `THREATLINT_SUPABASE_ENCRYPTION_KEY` with the gateway's other secrets, outside the server. If it is lost, the invited email addresses and names in Supabase cannot be read again. Never put either key in the repository, the profile image, the browser or a profile worker; profile workers do not receive them.

A key that is not 32 bytes in base64 stops the gateway at startup, and `journalctl -u threatlint-web` names the setting. These settings create no Supabase users; leave `THREATLINT_SUPABASE_CREATE_USERS` unset when the desktop app signs in to the same project ([why](web-app.md#create-supabase-users-on-sign-in)). If the project and secret key are set without the encryption key, the journal says so and invitations answer that the invitation store is unavailable. To check, send an invitation and confirm in the Supabase SQL editor that `public.threatlint_invitations` has its row, with `email_ciphertext` starting `v1:` and no readable address.

## Configure Auth0 and verify the deployed app

Set the SPA's allowed callback and logout URL to `https://app.threatlint.dev/`, and its allowed web origin to `https://app.threatlint.dev`. Keep the confirmed custom API audience `https://threatlint.dev/api`. Enable the GitHub connection; disable the Apple and database connections. SSO is [hidden for now](web-app.md#sso-is-hidden-for-now). For company entry points, enable the application's personal/business **Both** behavior and configure organization connections and explicit membership. Full settings are in the [Auth0 deployment guide](web-app.md#configure-auth0).

Verify the deployed release through the public hostname:

1. Open the HTTPS app and check valid TLS, login options and branding. Confirm `/healthz` responds and `/auth/session` rejects an unauthenticated request.
2. Complete a real permitted-provider sign-in. Confirm the root callback returns to the Workbench, the authenticated session is established and a profile container starts.
3. Save a model preference. Sign out, confirm the session endpoint returns 401, then sign back in and confirm the same profile restores it. Repeat in another browser to verify server persistence.
4. For a configured company, use `/c/<slug>/login` with a real member. Confirm its profile settings are separate from personal sign-in and from another organization. Confirm a nonmember cannot enter that company profile.
5. Confirm a second user does not inherit the first user's settings, reports or running jobs, and that WebSocket activities function through HTTPS: the status at the top reads **Connected**. Download a report of your own as a PDF.
6. With two members of the same company, finish a review as each. Within a minute, confirm each sees both reports and their findings on the **Findings** page, with the owner shown and their own marked **Yours**, and that each can download the other's PDF. Confirm a member of another company, and a personal sign-in, see neither.
7. Restart the gateway and repeat the settings and report library checks to verify state, database and volume persistence.

Mocked-issuer tests and local process-mode tests do not establish these live results. Record any unavailable social provider, organization entitlement, real-member account or optional workflow tool as an explicit verification limit.

## Compression

The HTTPS server in `deploy/nginx/threatlint-web.conf` compresses the page's static text with gzip: stylesheets (`text/css`), scripts (`text/javascript`) and SVG images, when a response is at least 1024 bytes. That cuts the Workbench page from about 1.2 MB to about 0.3 MB. Neither the gateway nor the Workbench compresses anything itself.

What is not compressed, and why:

- **API answers** (`application/json` and the other API types). They carry tokens next to text the requester controls. Compressing the two together over TLS lets an observer guess a token from the response sizes (the BREACH attack).
- **Event streams** (`text/event-stream`): a compressed stream stalls.
- **Report and API downloads** (`text/plain`, `text/csv`, `text/markdown`).
- **Raster images, video, PDF and Office files**: they are compressed already.

nginx always compresses `text/html` once gzip is on. That is safe because every HTML response is a static file (`index.html`, `login.html`), a fixed page or a report export with no secret and no request input in it; `web/tests/deploy-compression-pins.test.cjs` keeps that true.

`scripts/update-app-server.sh` does not touch nginx. To apply a changed site file, first update the release, then as root:

```sh
sudo diff -u /etc/nginx/sites-available/threatlint-web /opt/threatlint/current/deploy/nginx/threatlint-web.conf
sudo cp /etc/nginx/sites-available/threatlint-web /root/threatlint-web.nginx.bak
sudo install -o root -g root -m 0644 /opt/threatlint/current/deploy/nginx/threatlint-web.conf /etc/nginx/sites-available/threatlint-web
sudo nginx -t
sudo nginx -T | grep gzip
sudo systemctl reload nginx
```

Then check that nginx names each visitor to the gateway:

```sh
grep 'proxy_set_header X-Real-IP' /etc/nginx/sites-enabled/threatlint-web
```

If this prints nothing, the server still has an older site file: install it and reload nginx as above first. Only when it prints the line, add `THREATLINT_WEB_TRUST_PROXY=1` to `/etc/threatlint-web/web.env` if it is not there and restart the gateway. Without the setting all visitors share one sign-in limit, so one of them can use it up for everyone. With the setting but without the line, a visitor can send any `X-Real-IP` and avoid the limit.

The diff should show only the compression lines and the `X-Real-IP` header. If it shows anything else, the server's copy has local changes: review them before installing. `nginx -T` prints the whole configuration nginx loads, with every included file; the `grep` output should hold the site file's six directives, from `gzip on;` to `gzip_types text/css text/javascript image/svg+xml;` (the comments and the distribution's `nginx.conf` can add other `gzip` lines). If they are missing, the site is not enabled: check its link in `/etc/nginx/sites-enabled`. If `nginx -t` fails, put the backup back with `sudo install -o root -g root -m 0644 /root/threatlint-web.nginx.bak /etc/nginx/sites-available/threatlint-web` and do not reload.

Check it from any machine. Send `Accept-Encoding: gzip` and look for `Content-Encoding: gzip` and `Vary: Accept-Encoding` in the answer:

```sh
curl -sS -o /dev/null -D - -H 'Accept-Encoding: gzip' https://app.threatlint.dev/login.css
curl -sS -o /dev/null -D - -H 'Accept-Encoding: gzip' https://app.threatlint.dev/vendor/auth0-spa-js.js
curl -sS -o /dev/null -D - -H 'Accept-Encoding: gzip' https://app.threatlint.dev/auth/config
```

The first two answers show `Content-Encoding: gzip`. The `/auth/config` answer is JSON and shows no `Content-Encoding` line (it is also under 1024 bytes, so this is only a sanity check; the tests pin that JSON is never in the list). Without the `Accept-Encoding` header, no answer is compressed.

## Binary uploads

A person can upload one compiled binary of up to 100 MB for [binary analysis](binary-analysis.md). Two limits in front of the Workbench have to allow it, and `deploy/nginx/threatlint-web.conf` sets both in one block, `location ~* ^/api/binary-scans/?$`:

- `client_max_body_size 110m`: 100 MB for the binary and room for the parts of a form around it. Every other request keeps the site's `40m`.
- `proxy_request_buffering off`: without it nginx keeps the body of a request in a file below its `client_body_temp_path` until all of it has arrived. Threatlint promises that an uploaded binary is never written to a disk, so nginx passes its bytes on as they arrive. The gateway checks the sign-in and the role before it takes any of them, and passes them on to the person's Workbench the same way, so neither nginx nor the gateway ever holds the binary.

The same block has `error_log /var/log/nginx/error.log crit`. The address of an upload carries the name of the file. The access log never holds the query string of any request, but nginx writes the whole request line into its error log when a request fails, for example a body over the limit or a Workbench that does not answer. For this one address such errors are not logged. If the server's nginx writes its error log elsewhere, name that file here instead.

The block also sets the header `X-Threatlint-Unbuffered: 1` on what it passes on. A gateway with `THREATLINT_WEB_TRUST_PROXY=1` takes the upload of a binary only with this header and otherwise answers 503 with "This server is not set up for binary uploads yet." That is how a server whose nginx lacks the block shows it: every upload is refused. The refusal comes after nginx has received the binary, so each upload that is tried on such a server is still written to a temporary file of nginx, which removes it when the request ends. The header shows the missing block; only the block keeps a binary off the disk. A proxy other than the example must set the header only where it also passes the body on unbuffered.

**The live server needs the same edit, before the release.** `scripts/update-app-server.sh` does not touch nginx, and nothing in Threatlint can see how nginx is set. A server whose nginx does not have the block refuses an upload over 40 MB with nginx's own 413 page, and it writes every smaller binary to a temporary file on its disk before it passes it on. With `THREATLINT_WEB_TRUST_PROXY=1` the gateway then refuses the upload; without that setting the upload works, and the promise is broken without a sign of it. This is a step for the owner of the server, run once **before** the release that brings binary analysis is installed. The file comes from that release, so copy `deploy/nginx/threatlint-web.conf` of it to the server first, here as `/root/threatlint-web.conf`:

```sh
sudo diff -u /etc/nginx/sites-available/threatlint-web /root/threatlint-web.conf
sudo cp /etc/nginx/sites-available/threatlint-web /root/threatlint-web.nginx.bak
sudo install -o root -g root -m 0644 /root/threatlint-web.conf /etc/nginx/sites-available/threatlint-web
sudo nginx -t
sudo nginx -T | grep -A 3 'binary-scans'
sudo systemctl reload nginx
```

The diff should show only the new `location` block. If it shows anything else, the server's copy has local changes: review them first. The `grep` should print the block's first lines, with `client_max_body_size 110m;`, `proxy_request_buffering off;` and the `error_log` line. If `nginx -t` fails, put the backup back as described under [Compression](#compression) and do not reload. A reload does not interrupt people who are working. Until the release is installed the block changes nothing: the address answers 404.

If the release was installed first, run the same steps at once, and then remove what nginx may have kept: `sudo find /var/lib/nginx/body -type f -mmin +5 -print` lists files of request bodies that an interrupted request left behind (nginx removes the file of a request that ended).

How long an upload may take: nginx waits 60 seconds between two pieces of a body (`client_body_timeout`, its default), which a slow line still meets. The gateway and each Workbench give every other request five minutes to arrive whole and the upload of a binary 30 minutes, enough for 100 MB at about 0.5 Mbit/s; after that the connection is closed and the person uploads again. Nothing is to be set for this.

Memory: a Workbench holds an uploaded binary once, while it waits and is analysed, and overwrites it with zeros when the analysis ends. It holds at most two at a time (one that is analysed and one that waits), so up to 200 MB of a profile's memory (`THREATLINT_PROFILE_MEMORY_GB`, 2 GB by default) beside the analysis itself. A third upload is refused before any of it is read, with "A binary is already being analysed. Wait for it to finish."

Disk: the binary is never stored. What a finished analysis keeps is its report, saved in the profile's volume like every other report and shared only as every other saved report is, and its findings in the findings history. Downloads are made when they are asked for and are not kept. Binary analysis itself needs no database change, but the release that brings it has others: see [Update to a release](#update-to-a-release).

## Updates and recovery

Keep the application checkout, gateway state, company registry and Docker volumes distinct. To update, stop `threatlint-web`, select the reviewed release in `/opt/threatlint/current`, install production dependencies, rebuild the profile image and restart the service. Stopping the gateway closes its active workers while preserving volumes.

### Upgrade Node.js and npm

Run this before a release update whenever `node -v` reports a version below 22.23.4 or `npm -v` is not 12.2.3. It installs the latest Node.js 22 LTS from the official distribution, verifies it against the published checksums, and pins npm:

```sh
sudo systemctl stop threatlint-web
NODE_VERSION=$(curl -fsSL https://nodejs.org/dist/index.json | python3 -c "import json,sys; print(next(r['version'] for r in json.load(sys.stdin) if r['version'].startswith('v22.') and r['lts']))")
ARCH=$(dpkg --print-architecture | sed 's/amd64/x64/')
cd /tmp
curl -fsSLO "https://nodejs.org/dist/${NODE_VERSION}/node-${NODE_VERSION}-linux-${ARCH}.tar.xz"
curl -fsSLO "https://nodejs.org/dist/${NODE_VERSION}/SHASUMS256.txt"
grep " node-${NODE_VERSION}-linux-${ARCH}.tar.xz$" SHASUMS256.txt | sha256sum -c -
sudo tar -xJf "node-${NODE_VERSION}-linux-${ARCH}.tar.xz" -C /usr/local --strip-components=1 --exclude=CHANGELOG.md --exclude=LICENSE --exclude=README.md
sudo npm install --global npm@12.2.3
node -v   # v22.23.4 or later
npm -v    # 12.2.3
```

npm 12 runs dependency install scripts only for packages on its `allow-scripts` list. The gateway installs with `--ignore-scripts`, so nothing changes for it.

### Update to a release

The reviewed script `scripts/update-app-server.sh` does all of this in one run, including the Node.js and npm upgrade, and rolls the app back to the previous release, dependencies and profile image if the new one fails its health check. It builds the profile image as `threatlint-profile:<commit>`, points `THREATLINT_PROFILE_IMAGE` in `web.env` at it (keeping a timestamped `web.env.bak-*`), and after a successful update runs the [server cleanup](#server-cleanup-every-other-day) and installs its timer. If the cleanup or its timer fails, the script says so and the new release stays. Run it as root with the release's full commit SHA:

```sh
sudo git -C /opt/threatlint/current fetch origin main
sudo bash -c 'bash <(git -C /opt/threatlint/current show <commit>:scripts/update-app-server.sh) <commit>'
```

The release that brings the reports of organizations and binary analysis to the web app needs three things **before** the script runs: [migration 0014](../deploy/supabase/README.md#sealed-reports-migration-0014), then [migration 0015 with its function](../deploy/supabase/README.md#reports-in-the-web-app-migration-0015), and the nginx block for [binary uploads](#binary-uploads). A server without organizations in Supabase needs only the nginx block.

When a release changes `deploy/threatlint-web.service`, the script installs it before the start, keeps the unit from before as `threatlint-web.service.bak-*` beside it, and puts that back when it rolls the app back. Your own settings belong in a drop-in (`sudo systemctl edit threatlint-web`), which stays; a change made in the unit file itself is replaced. Every update also replaces the two units of the cleanup and switches its timer on.

Without the script, the steps by hand are:

```sh
sudo systemctl stop threatlint-web
sudo git -C /opt/threatlint/current status --short   # must print nothing
sudo git -C /opt/threatlint/current fetch origin main
sudo git -C /opt/threatlint/current checkout --detach <reviewed-commit-sha>
sudo npm --prefix /opt/threatlint/current/web ci --omit=dev --ignore-scripts
sudo docker build -f /opt/threatlint/current/Dockerfile.web -t threatlint-profile:local /opt/threatlint/current
sudo install -o root -g root -m 0644 /opt/threatlint/current/deploy/threatlint-web.service /etc/systemd/system/threatlint-web.service
sudo systemctl daemon-reload
sudo systemctl start threatlint-web
curl --fail --header 'Host: app.threatlint.dev' http://127.0.0.1:3000/healthz
```

Then install the units of the [server cleanup](#server-cleanup-every-other-day) as well.

A restart drops the sign-ins that [changes by an administrator](web-app.md#changes-by-an-administrator) need: each administrator is asked once to sign in again. The project gets [migration 0013 and its functions](../deploy/supabase/README.md#an-administrators-changes-in-the-web-app-migration-0013) only after the server runs a release that has them. To go back to a release from before 0013, first apply migration 0012 again as that section says, then update the server.

Back up `/var/lib/threatlint-web`, `/etc/threatlint-web`, the PostgreSQL database (`pg_dump`, see [`deploy/postgres/README.md`](../deploy/postgres/README.md#back-up-and-restore)) and all profile volumes together while the service is stopped, and the cleanup too (`sudo systemctl stop threatlint-cleanup.timer threatlint-cleanup.service`, and start the timer again afterwards). The database's integration settings need the key files in `/var/lib/threatlint-web`: restore both from the same backup. A state directory restored alone from an older backup is refused at the next start for every record file that differs from the imported one, whether or not the copy kept its file times. Schema migrations run when the new release starts and only add tables, columns and indexes, so the update script's rollback to a previous release with PostgreSQL support needs no database change. A rollback to a release without PostgreSQL support (the first update that adds `THREATLINT_DATABASE_URL`) runs from the files in `/var/lib/threatlint-web` as they were at the import and keeps its changes there; when the database release is deployed again, it refuses to start and names the records whose files changed. If their database copies did not change, its message gives a code: write it into `/var/lib/threatlint-web/documents-reimport` to confirm that the gateway ran from those files, and the next start imports them again. Otherwise choose a copy of each record ([files changed after the import](../deploy/postgres/README.md#files-changed-after-the-import)). Preserve `THREATLINT_PROFILE_NAMESPACE`, identity-to-profile mappings and organization IDs when restoring. Do not prune profile volumes as deployment cleanup. Restore to the same public origin and repeat the live sign-in and persistence checks before reopening access.

### Server cleanup every other day

`threatlint-cleanup.timer` runs `scripts/clean-app-server.sh` 30 minutes after each start of the server and then two days after each run, so a server that was switched off catches up. It has no fixed hour. The cleanup removes:

- `threatlint-profile` images, except the one `web.env` names and one version back for a revert. An image that a container still uses stays. If Docker does not list the current image under the name in `web.env` (`threatlint-profile:<tag>`), no image is removed and the run fails.
- The Docker build cache that no build used for a week. Docker does not record whose cache it is, so on a server where other software builds images, their unused cache goes too; the next build makes it again.
- In the home of each profile whose Workbench does not run: what a review left there that was cut off, and [copies of repositories](workbench.md#copies-of-repositories) that nobody used for two days. A Workbench that runs does this itself. Copies with changes stay, and so do reports and settings.

For the homes it starts a container of the current profile image for one profile after the other, without a network and with less memory than a Workbench has. When the person comes back meanwhile, the gateway removes that container and starts their Workbench. After 45 minutes it begins no further profile; the order is another one in each run, so each gets its turn. An image from before this function is noticed, and no profile is touched. The cleanup that an update runs leaves the homes out, and the timer does them right after it.

It never removes a volume or a container of others, never touches networks or the images of other software, and stops no Workbench. An update stops a running cleanup, and a cleanup that starts during an update does nothing.

The update script installs both units, so a server gets the timer with its first update to a release that has it. On a new server, or after an update by hand, install them yourself:

```sh
sudo install -o root -g root -m 0644 /opt/threatlint/current/deploy/threatlint-cleanup.service /opt/threatlint/current/deploy/threatlint-cleanup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable threatlint-cleanup.timer
sudo systemctl restart threatlint-cleanup.timer
```

To see when it runs next, whether the last run failed, and what it removed:

```sh
systemctl list-timers threatlint-cleanup.timer
systemctl --failed
sudo journalctl -u threatlint-cleanup
```

For the profiles, the journal has one line for each result with their number, for example `12 cleaned up`, and never says whose they are. A result that begins with `failed` makes the whole run fail; the next run tries again.

Before you go back to a release that does not have the cleanup, switch the timer off with `sudo systemctl disable --now threatlint-cleanup.timer`: the update script of that release does not know the cleanup, so the two could run at the same time. Once that release is there, a timer that was left on skips its runs. The next update to a release with the cleanup switches it on again. Never go back to a release from before commit `2323f780`: it cannot tell whether a Workbench is busy once the files of one of its workspaces were removed, so that Workbench would never be stopped.

### Back up the secrets keys

Integration secrets (tracker and source-control tokens, Azure DevOps passwords, GitHub App private keys) are encrypted before they reach the database or a file. Each organization and each personal scope has its own key, `secrets.key`, kept only on the gateway's disk in its scope folder: `/var/lib/threatlint-web/management/organizations/<scope>/` or `/var/lib/threatlint-web/management/personal/<scope>/`. The key never enters PostgreSQL, so a database dump alone cannot decrypt them. Back up these folders with the database, restore them together, and keep the backup as private as the secrets. A lost key, or a second gateway host that does not share these folders, means every connection of that scope must be connected again. On the first start of this release the saved connections move to the new key and the old `integration-management.key` is kept as `integration-management.key.retired`; a release from before this change cannot read the migrated records, so roll back by restoring the records and the old key together. See [Secrets at rest](workbench.md#secrets-at-rest).
