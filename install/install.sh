#!/bin/sh
# node9 installer for macOS and Linux.
#
#   curl -fsSL https://node9.ai/install.sh | sh
#
# What it does, all inside your home directory, no sudo:
#   1. Downloads Node.js (the version node9 runs on) into ~/.node9/runtime/node
#      and checks it against the SHA-256 list nodejs.org publishes.
#   2. Installs node9 (@node9/proxy from npm) into ~/.node9/runtime/pkg.
#   3. Writes a `node9` command to ~/.local/bin and, if that folder is not on
#      your PATH yet, adds one line to your shell profile.
#   4. Runs `node9 postinstall`: node9 setup on a new machine, or an upgrade
#      of the running background daemon on a machine already set up.
# Your own Node.js, nvm, Homebrew and PATH order are not touched. Running it
# again upgrades node9. If node9 is already installed with npm, it is upgraded
# with that npm instead.
#
# Source: https://github.com/node9-ai/node9-proxy/blob/main/install/install.sh
#
# Settings for tests:
#   NODE9_INSTALL_PACKAGE=<npm spec or .tgz>  install this instead of @node9/proxy@latest
#   NODE9_INSTALL_NO_SETUP=1                  stop before `node9 postinstall`

# Everything runs inside main, called on the last line, so a download cut
# short runs nothing.
set -eu

NODE_MAJOR=24
MARK='# added by the node9 installer'
LAUNCHER_MARK='node9 launcher, written by the node9 installer'

say() { printf '%s\n' "$*"; }
fail() {
  printf 'node9 install: %s\n' "$*" >&2
  exit 1
}

# fetch <url> <file>
fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    fail "needs curl or wget to download Node.js"
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    fail "needs sha256sum or shasum to check the Node.js download"
  fi
}

# A value safe to place in a single-quoted sh string.
sh_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

npm_hint() {
  say "Install node9 with npm instead (needs Node.js 22.12 or newer): npm install -g node9-ai"
}

detect_platform() {
  case "$(uname -s)" in
    Darwin) OS=darwin ;;
    Linux) OS=linux ;;
    *)
      say "This installer supports macOS and Linux. On Windows run:"
      say '  powershell -c "irm https://node9.ai/install.ps1 | iex"'
      exit 1
      ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) ARCH=x64 ;;
    arm64 | aarch64) ARCH=arm64 ;;
    *)
      say "No Node.js build for this processor ($(uname -m))."
      npm_hint
      exit 1
      ;;
  esac
  if [ "$OS" = linux ]; then
    # nodejs.org builds need glibc; Alpine and other musl systems lack it.
    if ls /lib/ld-musl-* >/dev/null 2>&1; then
      say "This Linux uses musl (Alpine?), which the Node.js builds do not support."
      npm_hint
      exit 1
    fi
  fi
}

# E1: a node9 that this installer did not write is upgraded the way it was
# installed, so a machine never ends up with two copies.
handle_existing_install() {
  existing=$(command -v node9 2>/dev/null || true)
  [ -n "$existing" ] || return 0
  [ "$existing" = "$LAUNCHER" ] && return 0
  if [ -f "$existing" ] && grep -q "$LAUNCHER_MARK" "$existing" 2>/dev/null; then
    return 0
  fi
  # This installer's copy exists but another node9 comes first on PATH:
  # upgrade this one (postinstall moves the hooks to it) and say so.
  if [ -f "$CLI" ]; then
    say "Note: $existing comes before this installer's node9 on your PATH."
    return 0
  fi
  if command -v npm >/dev/null 2>&1 && npm ls -g --depth=0 node9-ai >/dev/null 2>&1; then
    say "node9 is installed with npm ($existing). Upgrading it with npm."
    NPM_CONFIG_UPDATE_NOTIFIER=false npm install -g --no-fund --no-audit --loglevel=error \
      node9-ai@latest >/dev/null ||
      fail "npm could not upgrade node9. Run: npm install -g node9-ai"
    say "node9 $("$existing" --version 2>/dev/null || echo '') is installed."
    finish_with "$existing"
    exit 0
  fi
  if command -v brew >/dev/null 2>&1 && brew list --formula node9 >/dev/null 2>&1; then
    say "node9 is installed with Homebrew. Upgrade it with: brew upgrade node9"
    exit 0
  fi
  say "node9 is already installed at $existing, not by this installer."
  say "Upgrade it the way you installed it."
  exit 0
}

install_node() {
  index="$TMP/index.json"
  fetch "https://nodejs.org/dist/index.json" "$index" || fail "could not reach nodejs.org"
  # index.json lists the newest release first.
  version=$(grep -o "\"version\":\"v$NODE_MAJOR\.[0-9]*\.[0-9]*\"" "$index" | head -n 1 | cut -d'"' -f4)
  [ -n "$version" ] || fail "could not find a Node.js $NODE_MAJOR release on nodejs.org"

  if [ -x "$NODE_DIR/bin/node" ] && [ "$("$NODE_DIR/bin/node" -v 2>/dev/null || true)" = "$version" ]; then
    return 0
  fi

  name="node-$version-$OS-$ARCH"
  say "Downloading Node.js $version"
  fetch "https://nodejs.org/dist/$version/$name.tar.gz" "$TMP/$name.tar.gz" ||
    fail "could not download Node.js $version"
  fetch "https://nodejs.org/dist/$version/SHASUMS256.txt" "$TMP/SHASUMS256.txt" ||
    fail "could not download the Node.js checksums"
  expected=$(grep " $name.tar.gz\$" "$TMP/SHASUMS256.txt" | cut -d' ' -f1)
  actual=$(sha256_of "$TMP/$name.tar.gz")
  [ -n "$expected" ] && [ "$expected" = "$actual" ] ||
    fail "the Node.js download does not match its published checksum; nothing was installed"

  tar -xzf "$TMP/$name.tar.gz" -C "$TMP" || fail "could not unpack Node.js"
  mkdir -p "$RUNTIME"
  rm -rf "$NODE_DIR.new" "$NODE_DIR.old"
  mv "$TMP/$name" "$NODE_DIR.new"
  # A running daemon keeps its open binary after the rename; postinstall
  # moves it to the new one.
  if [ -d "$NODE_DIR" ]; then mv "$NODE_DIR" "$NODE_DIR.old"; fi
  mv "$NODE_DIR.new" "$NODE_DIR"
  rm -rf "$NODE_DIR.old"
}

install_package() {
  spec="${NODE9_INSTALL_PACKAGE:-@node9/proxy@latest}"
  say "Installing node9"
  # npm starts through `#!/usr/bin/env node`: the private Node goes first.
  # Its stdout is a summary ("added 97 packages"); errors stay on stderr.
  PATH="$NODE_DIR/bin:$PATH" NPM_CONFIG_UPDATE_NOTIFIER=false \
    "$NODE_DIR/bin/npm" install -g --prefix "$PKG_DIR" \
    --no-fund --no-audit --loglevel=error "$spec" >/dev/null ||
    fail "npm could not install node9"
  [ -f "$CLI" ] || fail "node9 was installed but $CLI is missing"
}

write_launcher() {
  mkdir -p "$BIN_DIR"
  if [ -e "$LAUNCHER" ] && ! grep -q "$LAUNCHER_MARK" "$LAUNCHER" 2>/dev/null; then
    fail "$LAUNCHER exists and was not written by this installer; move it away and run again"
  fi
  tmp_launcher="$BIN_DIR/.node9.$$"
  {
    say '#!/bin/sh'
    say "# $LAUNCHER_MARK. Do not edit:"
    say '# run the installer again to update it.'
    say "exec $(sh_quote "$NODE_DIR/bin/node") $(sh_quote "$CLI") \"\$@\""
  } >"$tmp_launcher"
  chmod 755 "$tmp_launcher"
  mv "$tmp_launcher" "$LAUNCHER"
}

# Prints the profile file a new terminal of this user's shell reads.
profile_file() {
  case "$(basename "${SHELL:-sh}")" in
    zsh) say "${ZDOTDIR:-$HOME}/.zshrc" ;;
    bash)
      if [ "$OS" = darwin ]; then
        # Terminal.app opens login shells: .bash_profile, else .profile.
        if [ -f "$HOME/.bash_profile" ] || [ ! -f "$HOME/.profile" ]; then
          say "$HOME/.bash_profile"
        else
          say "$HOME/.profile"
        fi
      else
        say "$HOME/.bashrc"
      fi
      ;;
    fish) say "${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/node9.fish" ;;
    *) say "$HOME/.profile" ;;
  esac
}

# Sets PATH_FILE when a line was added.
add_to_path() {
  PATH_FILE=""
  case ":$PATH:" in
    *":$BIN_DIR:"*) return 0 ;;
  esac
  file=$(profile_file)
  if [ -f "$file" ] && grep -q "$MARK" "$file" 2>/dev/null; then
    return 0
  fi
  mkdir -p "$(dirname "$file")"
  # BIN_DIR is $HOME/.local/bin: written with $HOME, as other tools do.
  case "$file" in
    *.fish) line="fish_add_path -g \$HOME/.local/bin $MARK" ;;
    *) line="export PATH=\"\$HOME/.local/bin:\$PATH\" $MARK" ;;
  esac
  # A file that does not end in a newline would glue our line to its last one.
  if [ -s "$file" ] && [ "$(tail -c 1 "$file" | od -An -c | tr -d ' ')" != '\n' ]; then
    printf '\n' >>"$file"
  fi
  printf '%s\n' "$line" >>"$file"
  PATH_FILE="$file"
}

# finish_with <node9 command>
finish_with() {
  if [ "${NODE9_INSTALL_NO_SETUP:-}" = 1 ]; then return 0; fi
  # Piped into sh, stdin is the script itself: setup reads the terminal.
  if [ -t 1 ] && (: </dev/tty) 2>/dev/null; then
    "$1" postinstall </dev/tty || setup_failed
  else
    "$1" postinstall </dev/null || setup_failed
  fi
}

# The install itself worked; only the setup step after it did not.
setup_failed() {
  say "node9 is installed, but its setup step did not finish (see the message above)."
  say "Check this machine with: node9 doctor"
}

main() {
  [ -n "${HOME:-}" ] || fail "HOME is not set"
  RUNTIME="$HOME/.node9/runtime"
  NODE_DIR="$RUNTIME/node"
  PKG_DIR="$RUNTIME/pkg"
  CLI="$PKG_DIR/lib/node_modules/@node9/proxy/dist/cli.js"
  BIN_DIR="$HOME/.local/bin"
  LAUNCHER="$BIN_DIR/node9"

  detect_platform
  handle_existing_install

  TMP=$(mktemp -d 2>/dev/null || mktemp -d -t node9)
  trap 'rm -rf "$TMP"' EXIT INT TERM

  install_node
  install_package
  write_launcher
  add_to_path

  say "node9 $("$LAUNCHER" --version 2>/dev/null || echo '') is installed."
  if [ -n "$PATH_FILE" ]; then
    say "Added $BIN_DIR to PATH in $PATH_FILE. Open a new terminal to use the node9 command."
  fi
  finish_with "$LAUNCHER"
}

main "$@"
