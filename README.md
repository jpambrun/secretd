# secretd (Blood)

secretd is a native local secret vault distributed as one executable, written in [Blood](https://github.com/anomalyco/blood). With no arguments it runs in the system tray; its `get` command asks the desktop process for approval before releasing a secret.

> [!WARNING]
> Blood is early pre-alpha and its `std.crypto` and `http.tls` libraries are unaudited. This Blood rewrite is experimental and not for production use.

This implementation is file- and protocol-compatible with the Deno and Rust implementations of `secretd`.

## Setup

Install Blood:

```sh
curl -fsSL https://blood-lang.org/install.sh | sh
export PATH="$HOME/.blood/bin:$PATH"
```

## Development

```sh
just check
just build
just run
```

In another terminal:

```sh
build/secretd get service/account/token
```

Use `secretd --show` to launch the tray service with its window open. Desktop launches detach from the invoking terminal; use `secretd desktop --foreground` when attached logs are useful for development or diagnostics.

On macOS, build and install the single executable with:

```sh
just install
```

The vault uses PBKDF2-HMAC-SHA-256 with 600,000 iterations and AES-256-GCM. Secret names and values are encrypted together. Temporary grants and activity history exist only in memory.

## AWS IAM Identity Center

secretd handles IAM Identity Center browser login with PKCE without invoking the AWS CLI or storing SSO settings in `~/.aws/config`.

1. Open **AWS SSO**, enter the access portal URL and IAM Identity Center Region, then complete sign-in using your default browser on the same computer. The browser returns to a temporary local callback; there is no device code to enter. secretd discovers the AWS accounts and roles assigned to that identity.
2. Assign a local profile alias to each account you want to expose, and select the discovered roles secretd should offer as read-only and admin. Connection details, discovery results, mappings, and OIDC tokens are stored inside the encrypted vault.
3. Add only the non-sensitive credential helper entries to `~/.aws/config`, using those aliases:

```ini
[profile dev]
credential_process = /absolute/path/to/secretd aws credentials dev
region = ca-central-1
```

4. Run tools normally. When a process asks for a configured profile, secretd opens a compact, non-activating approval window with its verified process tree and asks whether to deny the request or grant read-only or admin credentials. The approval window closes after the decision.
