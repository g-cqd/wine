# Keeping this fork current

## Policy

- `main` is the only working branch of g-cqd/wine.
- `master` mirrors upstream WineHQ; leave it alone.
- `athei` is read-only upstream (`https://github.com/athei/wine.git`, branch `arm64-patched`).
- Pre-rebase backups are kept as local branches/tags (`backup/pre-rebase-20261204`, `archive/nfsmw-macos-20261011`).

## Current upstream base

Rebased onto **WineHQ `wine-11.23` (`6a4bd25bb98`)** + the **athei `arm64-patched` (`aba5acda825`)** macOS/ARM64/msync/compatdb/winemac/winebus stack, with GameHub patches (WineKit HubRules, x86_64 build helper, dinput foreground acquire, winemac extra buttons, win32u Vulkan scaling, ntdll BOOLEAN syscall fixes, coreaudio polling timer skip) reapplied on 2026-12-04.
