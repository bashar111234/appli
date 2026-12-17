#!/bin/sh
ZIG_BIN="${ZIG_BIN:-$(command -v zig || echo /opt/zig/zig)}"
i=0
total=$#
while [ "$i" -lt "$total" ]; do
  arg="$1"
  shift
  i=$((i + 1))
  case "$arg" in
    --target=*) continue ;;
    -target)
      if [ "$i" -lt "$total" ]; then shift; i=$((i + 1)); fi
      continue
      ;;
  esac
  set -- "$@" "$arg"
done
exec "$ZIG_BIN" cc -target arm-linux-musleabihf "$@"
