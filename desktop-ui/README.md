# EvidenceForge Studio

The Tauri/React frontend for EvidenceForge Studio. The local Python service owns
workspace data, Codex conversations, and generation jobs; `eforge` remains the
deterministic worker.

Studio installers are available for Apple Silicon macOS, Ubuntu 24.04 Linux ARM64/x86_64,
and Windows 11 x86_64. See the [Studio guide](../docs/studio.md) for platform requirements
and acceptance limits. Installers bundle the app and Python runtime and do not need the
development tools below; Codex is installed separately for assisted authoring.

Studio and its bundled engine share one EvidenceForge release version. `pyproject.toml` is the
source of truth. `npm run version:sync` updates npm/Tauri/Cargo metadata and lockfiles; source
launches and app builds run it automatically. `npm run version:check` verifies consistency without
writes and is required in Studio CI and release publishing. Python release candidates such as
`2.2.0rc1` map to `2.2.0-rc.1` in SemVer metadata, while About displays the canonical product version.
About uses the main window's logo and Studio branding and includes the build commit for support.
Storage schema versions and private runtime identities remain independent of the product version.

To launch Studio from this checkout, first follow the
[development setup guide](../CONTRIBUTING.md#development-setup): install uv and managed Python,
Node.js 22/npm, stable Rust/Cargo, and the platform's native build tools and libraries.
The guide includes a Homebrew rustup option for macOS. Install the locked Python and frontend
dependencies as documented there, then run `uv run --no-sync eforge-studio` from the repository
root for the native window. Both source entry points invoke `tauri dev` and compile the Rust
shell; `uv sync` alone does not install its toolchain. If Cargo cannot be found, see
[source-launch troubleshooting](../CONTRIBUTING.md#source-launch-and-studio-tests).

For a browser preview, run `uv run python -m evidenceforge.studio.bootstrap` to start
the local service, then set `VITE_STUDIO_URL` and `VITE_STUDIO_TOKEN` from its
connection output before running `npm run dev` in this directory.

Run `npm test`, `npm run build`, and `npm run types:check` in this directory for
frontend checks. Both `eforge-studio` and `eforge-desktop` launch Studio; the Qt
prototype has been retired.

For a source-run macOS `.app`, use `npm run build:native -- --debug --bundles app`.
The wrapper builds with Tauri, then applies the transparent official forge mark as
the `.app` file icon through AppKit. The running app applies the same artwork to
its Dock icon. This avoids macOS adding a rounded background to the legacy icon.
The bundled ICNS and other platform icons also contain the full mark with alpha;
the original full-color sidebar logos remain unchanged. This is a development
bundle. For the standalone Apple Silicon app/DMG, use the
[standalone packaging instructions](../CONTRIBUTING.md#build-the-standalone-apple-silicon-app).
The [Studio guide](../docs/studio.md) covers installation and user workflows.
