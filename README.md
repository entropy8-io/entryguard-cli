# EntryGuard CLI and Agent

Command-line client (`eg`) and agent (`eg-agent`) for [EntryGuard](https://entryguard.io), a service that gives people and CI jobs time-limited, audited access to cloud and private infrastructure.

The EntryGuard service itself is a hosted product. This repository holds the parts that run on your machines, published so you can read and build what you install.

- **`eg`** starts and stops sessions, lists what you can open, and reaches private targets through tunnels.
- **`eg-agent`** runs inside your network. It applies your own whitelist scripts, carries tunnel connections to private hosts, and answers HTTP gateways that ask who may pass.

Full documentation: <https://docs.entryguard.io>

## Install `eg`

### Homebrew (macOS and Linux)

```bash
brew tap entropy8-io/entryguard https://github.com/entropy8-io/entryguard-io-cli
brew install entryguard
```

Homebrew 7 and later only loads formulas from taps you have approved. If the install is refused with "untrusted tap", approve this one and run the install again:

```bash
brew trust entropy8-io/entryguard
```

The formula is called `entryguard` because Homebrew already has an unrelated `eg`; the two cannot be installed together. The command it installs is `eg`.

### Download a release

Archives for macOS, Linux and Windows are on the [Releases](https://github.com/entropy8-io/entryguard-io-cli/releases) page, with a `checksums.txt` for each release.

```bash
# macOS, Apple Silicon
curl -sL https://github.com/entropy8-io/entryguard-io-cli/releases/latest/download/eg_darwin_arm64.tar.gz | tar xz
sudo mv eg /usr/local/bin/
```

Other platforms: replace the file name with `eg_darwin_amd64.tar.gz`, `eg_linux_amd64.tar.gz`, `eg_linux_arm64.tar.gz`, or download `eg_windows_amd64.zip`.

### Build from source

Requires Go 1.25 or later.

```bash
git clone https://github.com/entropy8-io/entryguard-io-cli.git
cd entryguard-io-cli
make build         # ./eg
make build-agent   # ./eg-agent
```

## Use `eg`

Create an API key in the EntryGuard web app, then:

```bash
eg profile add work          # stores the API key
eg resources                 # what you can open
eg session start --duration 4h
eg session stop
```

In CI, set `ENTRYGUARD_API_KEY` instead of creating a profile.

### Reach a private target from any network

```bash
eg connect staging-db
# ✓ staging-db is reachable on 127.0.0.1:5432
```

Each connection is signed with your session, so it does not depend on your IP address. For SSH, use it as a `ProxyCommand`:

```
Host bastion
  ProxyCommand eg connect bastion-ssh --stdio
```

See the [CLI documentation](https://docs.entryguard.io/cli/overview) for every command, and [`eg mcp`](https://docs.entryguard.io/cli/mcp) for use from AI assistants.

## Run `eg-agent`

Release archives for Linux and Windows are on the Releases page, and a container image is published as `ghcr.io/entropy8-io/eg-agent`.

```bash
eg-agent init   # asks for the API key and registers the agent
eg-agent run
```

Setup, tunnels and gateway integration are covered in the [agent documentation](https://docs.entryguard.io/agent/overview). Example configurations are in [`examples/`](examples).

## Security

Please report vulnerabilities privately to <support@entryguard.io>, not in a public issue.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The license covers the code in this repository. It does not cover the EntryGuard service, and it does not grant use of the EntryGuard name or logo.
