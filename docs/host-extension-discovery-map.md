# pi extension discovery map (source evidence)

This map documents exact pi `1.8.0` source locations from the pinned fixture. Line numbers refer to files inside the installed package; the reproducible fixture root is `fixtures/host-investigation/pi`. It records where code can enter and what runs before a trusted adapter. It does **not** claim runtime proof or protected-launch behavior.

## Verified package identity

- Package: `@earendil-works/pi-coding-agent@1.8.0`
- Executable export: `pi` → `dist/bundle/cli.js` (`node_modules/@earendil-works/pi-coding-agent/package.json`, pinned fixture)
- Registry tarball and integrity are recorded in `docs/host-investigation/sources.json`.
- Built-in extensions in exact source: `dist/extensions/index.js:5-12`
  - `llama.cpp`
  - `codemode` (`replaceable`)
  - `tool-search` (`replaceable`)
  - `mcp` (`replaceable`)

## Startup ordering observed in source

`dist/main.js`:

- `42` statically imports `./extensions/index.js`, so trusted built-in extension modules load as part of the CLI module graph before `main()`. This is not untrusted guest execution.
- `484` enters `main(cliArgs, options)`.
- `488` applies `--agent-dir` before subcommands are recognized.
- `497` takes the program resume token.
- `500` builds `extensionFactories = [...builtInExtensions, ...options.extensionFactories]`; factories are not invoked here.
- `501-505` applies `--offline` by setting `PI_OFFLINE=1` and `PI_SKIP_VERSION_CHECK=1`.
- `506` can run `auth` commands.
- `509-512` runs Windows update cleanup and managed install cleanup.
- `523-524` creates a bootstrap settings manager with `projectTrusted: false`.
- `527` handles package commands before normal runtime creation.
- `539` handles config commands.
- `542-546` handles `mcp` commands.
- `547` parses normal CLI arguments.
- `588` runs migrations.
- `590` creates startup settings services.
- `610` selects/creates the session manager.
- `642` creates `ProjectTrustStore(agentDir)`.
- `649-652` resolves CLI extension/skill/prompt/theme paths.
- `663` defines `createRuntime`.
- `705-718` passes wrapper-controlled resource-loader options, including `additionalExtensionPaths` and `noExtensions`.

The source therefore does not provide adapter ordering by merely being a sibling extension. A caller-controlled `-e` path can introduce executable code before any Membrane adapter unless the wrapper itself owns every `-e` value.

## Resource-loader ordering

`dist/core/resource-loader.js`:

- `258-283` constructor stores `additionalExtensionPaths` and `noExtensions`.
- `266-273` creates `DefaultPackageManager` before resources load.
- `365-370` `loadProjectTrustExtensions()` sets project trust false and performs a pre-trust load pass.
- `372-430` `reload()`:
  - `378-381` optional pre-trust extension load and trust resolution.
  - `385` resolves configured packages through the package manager.
  - `386-388` resolves CLI extension sources with `temporary: true`.
  - `412-425` records CLI extension metadata.
  - `426-427` when `noExtensions` is true, uses only CLI-enabled extensions; when false, merges CLI extensions with settings-discovered extensions and filters disabled built-ins.
  - `429` loads the final extension set.
- `513-541` `loadCurrentExtensionSet()`:
  - `514` `packageManager.resolve()`.
  - `515-517` resolves CLI extension sources.
  - `522` if `noExtensions` is true, uses only `cliEnabledExtensions` and excludes `builtin:` paths.
  - `529` loads non-builtin extension paths before inline factories.
  - `534-538` loads inline factories and drops replaceable duplicates.
- `570-602` `loadFinalExtensionSet()`:
  - `581` loads remaining non-builtin paths.
  - `552-562` built-in paths are instantiated from the trusted built-in map.
  - `586-592` inline extension factories load after path-based extensions.
  - `589-591` final extension order follows the resolved `extensionPaths` array.

Conclusion from source: `--no-extensions` plus a wrapper-owned `--extension <adapter>` is the narrow supported candidate. It is not yet runtime-proven that no discovered or configured package executes first, because package manager startup work remains a distinct test surface.

## Discovery and package sources

`dist/core/extensions/loader.js`:

- `492-521` loads extension modules through jiti and caches by resolved path and cache generation.
- `555-570` resolves and initializes one extension path; imports execute before the factory runs.
- `581-611` `loadExtensionsInternal()` loads paths sequentially and collects errors.
- `612-614` direct extension files must end in `.ts` or `.js`.
- `617-651` a directory is an extension entry through:
  - `package.json` field `pi.extensions`, or
  - `index.ts`, or
  - `index.js`.
- `653-689` directory discovery:
  - direct `*.ts` and `*.js` files;
  - one-level subdirectories with index/manifest;
  - symlinks to files or directories are accepted.
- `694-730` `discoverAndLoadExtensions(configuredPaths, cwd, agentDir, eventBus)` order:
  1. Project local: `<cwd>/.pi/extensions/`
  2. Global: `<agent-dir>/extensions/`
  3. Explicitly configured paths

The CLI startup path uses package-manager resource resolution in addition to this exported helper; wrappers and tests must not assume discovery order from one code path alone. `DefaultResourceLoader` and `DefaultPackageManager` are the runtime paths cited above.

## Package-manager execution surface

`dist/core/package-manager.js`:

- `748-788` `resolve()`:
  - reads project settings packages first, then global/user settings;
  - deduplicates package identity;
  - resolves package sources;
  - resolves local settings resources;
  - adds auto-discovered resources;
  - adds built-in extension resources.
- `790-801` `resolveExtensionSources()` resolves `builtin:<name>` paths and package sources for CLI extension arguments.
- `1114-1198` `resolvePackageSources()` installs missing packages, checks installed versions, and may install updates for unversioned sources.
- `1620-1623` `runNpmCommand()` invokes the configured package manager.
- `1624-1638` git dependency installs can run `npm install` with dev/peer dependencies controlled.
- `1646-1674` managed npm installs use `install ... --prefix <root> --legacy-peer-deps --no-audit --no-fund`.
- `1671-1675` `installNpm()` ensures and installs a package source.

This source evidence shows that configured packages can cause package-manager execution during resource resolution. Whether an arbitrary configured package can install lifecycle scripts at startup is a runtime test requirement; the quoted npm command does not pass `--ignore-scripts`.

## CLI-disabled surfaces

`dist/cli/args.js`:

- `193-196` explicit `--extension/-e` appends an extension path.
- `197-199` `--no-extensions/-ne` disables discovery and built-in extensions but explicit `-e` paths still work.
- `225-227`, `228-230`, `231-233`, `234-236` disable skills, prompt templates, themes, and context files.
- `268-271` `--approve` or `--no-approve` sets project trust override.
- `272-274` `--offline` disables startup network operations.
- `278-293` unknown long flags are stored in `unknownFlags`; extension flags are intentionally extensible.
- `325-333` package and configuration commands are printed in help.

## Unknowns that remain

- Actual startup timing for package installs and lifecycle scripts under configured packages.
- Whether stale `.pi` directories or ancestor context files can alter policy before wrapper preflight.
- Reload/new/resume/fork behavior for wrapper-owned state and flags.
- Exact built-in authority for each built-in extension at runtime.
- Windows path canonicalization, junctions, aliases, and case behavior.
- macOS behavior remains excluded until tested on macOS.
