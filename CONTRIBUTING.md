# Contributing to MiniGate

Thanks for considering a contribution. MiniGate is a small OpenWrt LuCI
application, so focused and testable changes are easiest to review.

## Useful Areas

- OpenWrt and ImmortalWrt compatibility fixes
- LuCI UI improvements
- DDNS and ACME reliability
- reverse proxy safety and generated Nginx configuration
- login guard detection, nftables recovery, and ban-list handling
- installation, upgrade, and release packaging
- documentation and screenshots

## Architecture & Adding New Features

MiniGate follows a **zero-build, OpenWrt-native vertical-slice architecture** with a single unified `--mg-*` design system (inspired by Nginx Proxy Manager / Tabler):

- **Frontend (LuCI Views + Static Assets)**:
  - `luasrc/view/minigate/*.htm`: Pure HTML skeletons only (no inline `<style>`, no inline `<script>`).
  - `root/www/luci-static/resources/minigate/minigate.css`: Single Design System (`--mg-*` tokens + shared components, light/dark + Argon/Bootstrap/Material/OpenWrt 2020 compatible).
  - `root/www/luci-static/resources/minigate/minigate-pages.css`: Page-scoped CSS refinements (all using `--mg-*` tokens).
  - `root/www/luci-static/resources/minigate/minigate.js` & `ui.js`: Core `window.MG` runtime (`api`, `toast`, `modal`, `drawer`, `confirm`, `pollJob`, `geo`) and shared `MG.ui` rendering primitives.
  - `root/www/luci-static/resources/minigate/pages/<domain>.js`: Cached, pre-gzipped JS modules per tab (large domains such as `proxy` split further into `proxy-site-drawer.js` + `proxy-forward.js` + `proxy.js`).
- **Backend Lua Controller**:
  - `luasrc/controller/minigate.lua`: Thin route table and submodule loader only.
  - `luasrc/model/minigate/core/{constants,util,validate,uci,cert}.lua`: Shared Lua 5.1 utilities.
  - `luasrc/model/minigate/api/{jobs,overview,provider,ddns,acme,listener,proxy,forward,login_guard,log}.lua`: Focused API handler module per feature domain.
- **Backend Shell Engines**:
  - `root/usr/lib/minigate/proxy.sh` + `proxy/{common,cert,access,render,conflict,forward,lan_dns,runtime}.sh`
  - `root/usr/lib/minigate/providers/*.sh`, `ddns.sh`, `acme.sh`, `login_guard.sh`, `notify.sh`, `job.sh`

### 4-Step Checklist for Adding a Feature

1. **UCI Schema**: Define options in `root/etc/config/minigate` (and add migration in `root/usr/lib/minigate/migrate.sh` if upgrading existing configs).
2. **Engine**: Implement router-side POSIX `/bin/sh` logic in `root/usr/lib/minigate/<domain>/` (avoid Bashisms).
3. **API**: Add handlers in `luasrc/model/minigate/api/<domain>.lua` and register routes in `luasrc/controller/minigate.lua` (`post(...)` for all state-changing endpoints).
4. **UI**: Add or update the thin HTML shell in `luasrc/view/minigate/<domain>.htm`, put JS in `pages/<domain>.js`, reuse `MG.ui` + `--mg-*` tokens, and keep static CSS in `minigate-pages.css`. Packaging scripts (`Makefile`, `scripts/build-ipk.sh`, `install.sh`, `update.sh`) automatically pre-compress all `.css`/`.js` assets into `.gz`.

## Development Notes

Please keep changes compatible with `/bin/sh` on OpenWrt. Avoid Bash-only
syntax in router-side scripts.

Before opening a pull request:

1. Run shell scripts with `sh` where possible.
2. Check that generated configuration paths are explicit and conservative.
3. Run `MINIGATE_TEST_LUA=lua5.1 node --test tests/*.test.cjs` and ensure all tests pass.
4. Update README or release notes when user-facing behavior changes.

## Releases

Use the Asia/Shanghai publication date as `YYYY.M.D`. The first release on a
date has no suffix; further releases use `-1`, `-2`, and so on. Tags start with
`v`. Never replace an existing release with different code.

Update `PKG_VERSION` in `Makefile` and `scripts/build-ipk.sh`, and
`CURRENT_VERSION` in `root/usr/lib/minigate/update.sh` together. Add the actual
release notes in `releases/v<VERSION>.md` and update README download examples.
Run `node --test tests/*.test.cjs` before pushing a commit containing
`[release]` to `main`. The workflow validates the date, next sequence, and
matching versions before building and publishing.

## Pull Requests

Good pull requests usually include:

- a short problem statement
- what changed
- how it was tested
- screenshots for LuCI UI changes
- any compatibility notes for opkg, apk, or SDK builds

Security-sensitive changes should follow `SECURITY.md` and avoid publishing
exploit details before a fix is ready.
