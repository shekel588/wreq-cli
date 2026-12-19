#!/bin/sh
(
    set -eu
    platform="$(uname -s)/$(uname -m)"
    case "$platform" in
        Linux/x86_64|Linux/amd64) asset=wreq-linux-x86_64 ;;
        *) echo "wreq: unsupported platform: $platform (need Linux x86_64)" >&2; exit 1 ;;
    esac

    if [ "$(id -u)" = 0 ]; then
        bin=/usr/local/bin
    else
        bin="${HOME:?HOME is not set}/.local/bin"
    fi

    # Stage on the destination filesystem so a failed update keeps the old binary.
    mkdir -p "$bin"
    tmp=$(mktemp -d "$bin/.wreq.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    base=https://github.com/shekel588/wreq-cli/releases/latest/download
    for file in "$asset" "$asset.sha256"; do
        curl -q -fsSL --proto '=https' --retry 2 "$base/$file" -o "$tmp/$file"
    done
    read -r expected name < "$tmp/$asset.sha256"
    actual=$(sha256sum "$tmp/$asset")
    if [ "$name" != "$asset" ] || [ "$expected" != "${actual%% *}" ]; then
        echo "wreq: SHA-256 verification failed" >&2
        exit 1
    fi
    chmod 755 "$tmp/$asset"
    version=$("$tmp/$asset" --version)
    mv -fT "$tmp/$asset" "$bin/wreq"
    printf '%s installed at %s/wreq\n' "$version" "$bin"
    case ":${PATH:-}:" in
        *":$bin:"*) ;;
        *) printf 'To use wreq in this shell: export PATH="%s:$PATH"\n' "$bin" ;;
    esac
)
