#!/bin/sh
ZIG_BIN="${ZIG_BIN:-$(command -v zig || echo /opt/zig/zig)}"
exec "$ZIG_BIN" ar "$@"
