# EvidenceForge Studio guide

EvidenceForge Studio is a desktop workspace for authoring scenarios and packs, validating inputs,
generating logs, and reviewing evaluations. Existing CLI and native chat-skill workflows are still
supported. Studio is a supplement, not a replacement.

Studio installers are available for **Apple Silicon macOS**, **Ubuntu 24.04 Linux
ARM64/x86_64** and **Windows 11 x86_64**. Intel macOS installers are not enabled; other Linux distributions
and desktop environments remain outside the accepted baseline. macOS field testing covers
macOS 26 and 27.0.1; the configured macOS 13 deployment floor is not acceptance of older hosts.
See [release platforms and validation](releases.md).

These are the computers that run Studio. They are independent of the Windows, Linux or
macOS 27 arm64 systems being simulated. See the
[platform/log matrix](../README.md#supported-log-formats) and [Mac guide](macos.md).
This guide follows the current source tree; features added since a published installer require
a newer build. Release notes define the installed version's capabilities.

The app bundles Python, the EvidenceForge engine, runtime dependencies, catalogs, templates,
and authoring skills. You do not need a source checkout, a separate Python installation, uv,
Node.js, or Rust to use it. Codex-assisted authoring requires you to install and sign in to Codex
yourself; Codex is not included with EvidenceForge. Validation, generation, evaluation, and bundle
viewing work without Codex.

**Running from the repository instead?** Both `uv run eforge-desktop` and
`uv run eforge-studio` launch a Tauri development build. They require Python/uv,
Node.js/npm, Rust/Cargo, and platform build tools, even if you are only using the app.
Follow the [source setup guide](../CONTRIBUTING.md#development-setup), including the macOS
Homebrew option and [Cargo troubleshooting](../CONTRIBUTING.md#source-launch-and-studio-tests).
The standalone engine/CLI does not require Studio's Node.js/npm or Rust/Cargo toolchains.

## Windows x86_64 installation

The Windows installer targets Windows 11 x86_64 on local NTFS. Windows ARM,
32-bit Windows, Windows 10 and Windows Server desktop qualification are outside its
scope. Hosted Windows Server CI is engineering evidence, not Windows 11 acceptance.

Download `EvidenceForge-Studio-<version>-windows-x86_64-setup.exe` and its adjacent
`.sha256` from the same [GitHub Release](https://github.com/Cisco-Talos/EvidenceForge/releases),
then compare the digest in PowerShell before running setup:

```powershell
$setup = 'EvidenceForge-Studio-<version>-windows-x86_64-setup.exe'
(Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
Get-Content "$setup.sha256"
```

The single NSIS setup EXE offers **Just me** and **Everyone**. Both choices require
administrator approval. Everyone shares the installed application files. Studio
stores settings, credentials, helpers, job records, runtime caches and workspace
selection in per-account private directories; genuine separate-account isolation
still awaits acceptance. Launch Studio normally after setup exits; the installer
does not launch it. If changing installation scope, uninstall the existing copy
first. Uninstall preserves private state, retained runtimes and authored work by default;
interactive removal offers three separate cleanup choices for the desktop account.
Automatic runtime cleanup is not yet available on Windows.

WebView2 is downloaded during setup only when needed. No development tools or
separately installed Python are required. Native Windows Codex is separately
installed and signed in; Windows authoring requires native MXC support and
permitting Codex policy.
WSL integration is not included. Windows npm shims are resolved to Codex's native
executable rather than executed through a shell.

Automatic discovery first respects the executable override in Settings and the
launch environment, then searches PATH. Windows also checks the current account's
standalone CLI directory (`%LOCALAPPDATA%\Programs\OpenAI\Codex\bin`),
`%USERPROFILE%\.local\bin`, npm's usual `%APPDATA%\npm` directory, and the
registered `OpenAI.Codex` desktop package. Custom install locations can be set in
**Settings → Authoring & tools → Codex executable**. Discovery does not install
Codex or edit its saved configuration. Packaged Windows Studio selects MXC for its
own child process; other Codex sessions retain their saved sandbox selection.

First launch shows runtime verification and installation progress. A changed
payload shows **Updating Studio**; extracting a private runtime is separate from
upgrading saved data. An ordinary storage/ownership startup failure offers
**Retry startup**, without implying that saved schemas need an upgrade.
Studio can remove outside read-only permissions from its own account-owned
`.eforge\studio` metadata directory. Foreign owners, outside write access and
unsafe paths are refused. Authored workspace permissions and private file ACLs
remain protected.

**Starting Studio** covers launching the local helper and indexing the workspace.
On macOS and Linux, Studio allows 24 seconds to find the helper. Once it verifies the
running helper, it allows up to 120 seconds in total for readiness. Windows allows
120 seconds from the start. Studio reports a helper that exits during startup promptly.

**Opening workspace** means the helper has connected and Studio is loading the
scenario library and saved run history. This step has a separate 120-second limit.
Large workspaces may take longer on the first load while Studio compares saved inputs
with edited scenarios. Leave the window open while the progress indicator is active.
The private `logs/service.log` records UTC timestamps, elapsed time, process ID and
runtime identity without connection credentials. The `workspace_snapshot` and
`workspace_snapshot_ready` entries bracket the first library read. Idle event sockets
close cooperatively during shutdown.

Studio selects MXC for its packaged Windows Codex process and checks that it can
run the private CLI read-only before connecting authoring. This requires a
[compatible device and permitting policy](https://learn.chatgpt.com/docs/windows/windows-sandbox#mxc-compatibility).
The legacy elevated sandbox uses a separate account and cannot execute Studio's
private runtime. Studio does not fall back to that account or broaden
runtime ACLs. Startup failures retain a bounded underlying diagnostic; a CLI
exception does not establish that Windows lacks MXC.

Successful packaged authoring with MXC remains pending Windows 11 acceptance.
Hosted Server CI cannot provide that evidence: it tests native legacy filesystem
restrictions and the real packaged transport's rejection before authoring. The
verification report records this limitation. Deterministic tools remain usable.

The app and installer are unsigned. Browser downloads may show SmartScreen's
unrecognized-app warning; enterprise policy can prevent bypass. Smart App Control
can block unknown unsigned executables without a per-app exception. A checksum
verifies the downloaded bytes but does not grant Windows trust. Use Studio only
where local policy permits it; do not disable organization security controls.

Build on native Windows x86_64 after installing the development prerequisites:

```powershell
uv sync --locked --extra studio --extra dev
npm --prefix desktop-ui ci
uv run python scripts/package_studio_windows.py
```

The output is `dist/windows/EvidenceForge-Studio-<version>-windows-x86_64-test-setup.exe`
with a SHA256 file; `--release` uses the published filename without `-test`. Installer
Builds accepts `windows-x86_64` (or `all`) on the feature ref; its disposable Windows
runner exercises both installation scopes and writes a verification report alongside
the artifact. The Release workflow builds the same installer in release mode, verifies
it the same way and publishes it with the macOS and Linux installers. The verifier refuses to run on an
ordinary workstation or one with an existing Studio installation.

During development, dispatch **Windows Studio Preview** on a feature branch. Its
default mode runs native Windows checks and installer qualification. For rapid
laptop test/fix iterations, select the explicit `build-only` option:

```sh
gh workflow run windows-preview.yml --ref YOUR_FEATURE_BRANCH -f build-only=true
```

This mode builds the unsigned EXE and checksum without running acceptance suites.
It uploads `unqualified-windows-installer-x86_64`, with `.build.json` metadata
identifying the source commit, runtime payload, toolchain and `qualification: not_run`.
The normal qualified artifact remains `preview-installer-windows-x86_64` and requires
both native service/recovery and installed-scope verification. Dependency/build
caches and cancellation of superseded runs apply to both modes. Run full
cross-platform CI and qualified installer checks before declaring testing complete;
normal PR integration gates and Installer Builds retain their existing defaults.

Windows 11 interactive testing must still cover downloaded-file trust controls,
both scopes, cancelled UAC, separate administrator credentials and intended-user
ownership, normal-user launch, authoring/sign-in, dialogs, scaling and imports/
exports. Genuine separate-account isolation remains a separate acceptance gate.

### Reset Windows Studio for a fresh installation test

Quit Studio and finish or pause all background work. In Windows Settings → Apps →
Installed apps, choose **EvidenceForge Studio → Uninstall**. Existing installations
can also use the installer's **Install / Reinstall** or **Uninstall** page, which
appears before the installation-scope page.

Update an older installation once before testing these choices: its previously
installed uninstaller cannot acquire new features from a downloaded setup file.
The interactive uninstaller offers three **unchecked** choices. Leaving them all
unchecked removes only the application:

- **Studio settings, credentials, caches and retained runtimes:** the current
  account's `%LOCALAPPDATA%\EvidenceForge` and Studio WebView profile.
- **EvidenceForge skills and publisher identity:** known EvidenceForge files under
  the account's `.agents/skills`, legacy `.codex/skills` and `.claude/commands/eforge`,
  plus `.eforge/publisher.yaml`. This also affects standalone CLI/agent integrations.
  Listed skill files include local edits; unrelated files and skill parents stay.
- **Workspace data:** exact app-managed folders,
  recognized scenario files and run bundles in known workspaces, plus the account's
  imported pack-release library. The workspace
  root, unrelated files, other accounts and external/custom output parents stay
  when only some cleanup categories are selected.

Selecting **all three** performs a full clean of dedicated EvidenceForge folders,
including their unregistered and manually added content: the default and known
legacy `EvidenceForge` workspace roots, `%USERPROFILE%\.eforge`, both private
Studio data roots, and the individual EvidenceForge skill folders. Shared agent
parents and sign-in data stay. Arbitrary custom workspace containers retain
selective cleanup and unrelated content.

Clicking **Uninstall** with any content selected opens an **Are you sure?**
confirmation listing only the selected categories, with **Yes / Cancel** buttons
and **Cancel** selected by default. Choosing Cancel returns to the choices without
starting deletion. Application-only
removal does not ask this content question. The page uses a short status line and
a progress bar rather than a scrolling details pane. Checkbox selection checks
the selected roots without enumerating their contents. Shared locations retain
selective discovery of known EvidenceForge files. Folder approval covers its
current contents when removal reaches them, including changes since selection.
Removal uses one pass and one animated progress display, without a separate
inventory, staging tree or rollback copy. Windows still has to delete each file.
Deleting synced content may also delete its cloud copies. Canceling before
confirmation removes no data and cancels application uninstall. Active
helpers, retained jobs, runtime leases, publishing and run ownership block cleanup;
cleanup never terminates jobs. Links, junctions, unsafe ownership, unsupported
filesystems and replaced folder roots cause refusal. If removal encounters a
locked or unsafe entry, it stops and reports that some selected content may already
be gone. It preserves content recreated after writer fences close rather than
starting another recursive pass.

For **Everyone**, the app uninstaller may be elevated, but cleanup runs using the
same-session Windows desktop user's unelevated token and Known Folders. It never
uses the alternate UAC administrator's profile. If that account cannot be safely
identified, only app removal with all data preserved is available. Silent/passive
uninstall and upgrades preserve data and never request destructive confirmation.
Genuine alternate-account/UAC desktop acceptance remains required.

Remove old installer downloads separately to avoid testing the wrong snapshot.
Codex, its sign-in/configuration/history, unrelated skills and WebView2 stay.
Windows install history, cloud recovery history and independent backups are
outside this application-state reset. Custom output locations or unrecognized
files listed as preserved need separate manual review if you also want them gone.

## Install and open Studio

### macOS installation

1. Download `EvidenceForge-Studio-3.0.0-aarch64.dmg` and its `.dmg.sha256` file from
   the [3.0.0 release](https://github.com/Cisco-Talos/EvidenceForge/releases/tag/v3.0.0).
2. In the download folder, verify the image with:

   ```sh
   shasum -a 256 -c EvidenceForge-Studio-3.0.0-aarch64.dmg.sha256
   ```

3. Open the DMG and drag **EvidenceForge Studio.app** to **Applications**.
4. Eject the DMG and open Studio from Applications.
5. If macOS blocks the first launch, use **System Settings → Privacy & Security → Open Anyway**
   for this app, then confirm opening it. The current app has no Developer ID signature or
   notarization. See [Apple's instructions](https://support.apple.com/102445).

The 3.0.0 app bundle is ad-hoc signed. If an earlier installer produced a “damaged” message,
download the current DMG, verify its checksum and reinstall.

First launch expands the private bundled runtime; later launches reuse it. The app opens no
terminal and downloads no additional runtime. Application updates are manual; see
[updates and runtime retention](#updates-and-runtime-retention).

### Linux AppImage installation

Download the AppImage and adjacent `.sha256` from the same
[GitHub Release](https://github.com/Cisco-Talos/EvidenceForge/releases). Choose `aarch64`
for an ARM64 desktop or `x86_64` for an x64 desktop; the images are not interchangeable.
The `3.0.0` filenames are shown below for ARM64. Substitute your selected version
and architecture in every filename. Locally built previews add `-test` and are separate from
published release assets.

```sh
sha256sum -c EvidenceForge-Studio-3.0.0-aarch64.AppImage.sha256
chmod +x EvidenceForge-Studio-3.0.0-aarch64.AppImage
./EvidenceForge-Studio-3.0.0-aarch64.AppImage
```

The builder baseline is glibc 2.39. Compatibility with other distributions is pending native
acceptance; building against newer libraries can exclude older hosts. Ordinary AppImage launch
uses FUSE 2 (`libfuse2t64` on Ubuntu 24.04). If FUSE is unavailable, use
`./EvidenceForge-Studio-3.0.0-aarch64.AppImage --appimage-extract-and-run`.
See [Tauri's AppImage limitations](https://v2.tauri.app/distribute/appimage/#limitations) and
[AppImage FUSE guidance](https://docs.appimage.org/user-guide/troubleshooting/fuse.html).

If ordinary launch reports that `libfuse.so.2` is missing, follow the
[AppImage launch prerequisites in CONTRIBUTING.md](../CONTRIBUTING.md#appimage-launch-prerequisites).

AppImage launch and runtime extraction do not require sudo. The image bundles its application
dependencies, including WebKitGTK's GStreamer plugins, but still depends on compatible host
system libraries and a working graphical desktop. Other distributions and desktop environments
have not yet completed acceptance.

First launch installs the checksum-verified bundled runtime under
`$XDG_DATA_HOME/evidenceforge/runtimes`, defaulting to `~/.local/share/evidenceforge/runtimes`.
The retained runtime permits Studio's service and jobs to outlive the temporary AppImage mount.
Codex remains a separate installation; its Linux sandbox prerequisites apply below.

An ordinary AppImage launch registers **EvidenceForge Studio** in your application menu with
the EvidenceForge logo. Its launcher is stored under
`$XDG_DATA_HOME/applications/evidenceforge-studio.desktop` (normally
`~/.local/share/applications/`), and its icon is retained under
`$XDG_DATA_HOME/evidenceforge/desktop/`. This lets GNOME identify the running window after the
temporary AppImage mount disappears. If you move the AppImage, launch it from its new location
once to refresh the managed launcher. A pre-existing custom launcher without the
`X-EvidenceForge-Managed=true` marker is preserved. Source and isolated acceptance launches
do not create this registration.

The AppImage also bundles GStreamer plugins required by WebKitGTK. If startup reports
`GStreamer element appsink not found` despite working system plugins, use a verified current
build. The initial local `2.2.0a2` preview omitted those plugins; published builders now verify
them. VM graphics warnings such as
`VMware: No 3D enabled` also occurred with the working source app; they alone do not establish
that Studio failed to launch.

### Connect Codex for assisted authoring

Codex installation and environment setup are maintained in
[CONTRIBUTING.md](../CONTRIBUTING.md#codex-authoring-and-linux-sandbox-tests).
After installation, click the Codex status dot in the header and choose **Login**, or use
**Settings → Authoring & tools → Sign in**. Both open the same Codex browser login flow. Studio
uses Codex for its scenario and pack conversations. Your Codex credentials remain in Codex's
own storage.

The status dot is red when disconnected, yellow when connected but signed out or unavailable
for work, and green when connected with a signed-in account and an available model. Click it
in any state to see connection, account and work details. **Login** is disabled while disconnected
and stays available in yellow and green states. **Reconnect** replaces the connection; the dialog
warns when that will interrupt active turns.

Studio looks for `codex` on PATH, in `~/.local/bin` on Linux, in common macOS CLI locations,
and in Codex.app's bundled CLI.
Finder starts apps with a minimal PATH, so a terminal and Studio can discover different Codex
executables. Different Codex versions can expose different model catalogs for the same account.

To use the same executable in both, run `command -v codex` in your terminal and enter its absolute
path under **Settings → Authoring & tools → Codex executable**. Save, then click the Codex status
dot in the header and reconnect when authoring is idle.

Studio installs missing bundled EvidenceForge Codex skills when a conversation needs them.
Author chat resolves EvidenceForge commands through the running Studio instance on every
turn, including after reopening a conversation in a different installation. Scenario validation
uses the same CLI, workspace and configuration selection as the Validate button. Chat runs
validation with `--no-record`; the button saves the report. Expand **Validation engine** in
the results to see the selected command and, for engines that report it, the build identifier.

The installation location defaults to **Global** under **Settings → Authoring & tools**.
Existing skill directories and disabled skills are preserved; use **Install or update** to
explicitly update or repair an installation.

### Linux Codex sandbox setup and troubleshooting

Linux assisted authoring needs a working Codex command sandbox. Package installation,
Ubuntu AppArmor configuration, diagnostics and the sandbox smoke test are maintained in
[CONTRIBUTING.md](../CONTRIBUTING.md#codex-authoring-and-linux-sandbox-tests).

Studio surfaces relevant warnings from Codex's existing startup check. The notice identifies
a likely setup problem; it does not validate every sandbox operation or modify system settings.
After repairing the environment, reconnect through Studio's header status dot when authoring
is idle and retry the failed command.

## Start with a workspace

On Windows, Studio creates new workspaces in `%USERPROFILE%\EvidenceForge`
(typically `C:\Users\<user>\EvidenceForge`), outside Documents folder backup.
On macOS the default is `~/Documents/EvidenceForge`. On Linux it uses the Documents
directory configured through XDG; if no distinct Documents directory is configured,
it uses `~/EvidenceForge`. Saved workspace choices and explicit overrides stay unchanged.
Use **Settings → Workspace** to select another location. Workspace selection is independent of
where Studio was launched. Projects organize library entries within a workspace.

### Bundled example scenarios

Each OS user's first Studio launch creates an **Example Scenarios** project in their initial
default workspace. The collection may be empty in releases before examples are contributed.
Existing Studio users can add it through **Settings → Workspace → Install examples** (shown as
**Update examples** once the examples project receives automatic updates).
The same action installs the current collection in any selected workspace and restores removed
examples or a deleted examples project. The folder icon beside the bundled examples path opens the
ordinary files.

After installation, open windows refresh the library and project assignments automatically;
no restart is required to see newly installed scenarios in **Example Scenarios**.

Examples are published scenarios under the `evidenceforge` publisher. Like Packs, the library
shows the latest installed release by default; its **+N** expander and **Versions** retain
access to earlier releases and their runs. **New draft** and **Duplicate…** offer a destination project,
defaulting to Ungrouped, and use your configured publisher or an anonymous draft until publication.
Official sources and exact ancestry stay intact.

Product updates add bundled scenarios and versions automatically only in the initial default
workspace while its tracked examples project exists. Renaming that project preserves updates;
deleting it stops them. Deleting an individual example suppresses future automatic versions of
that scenario until manual installation. Custom workspaces remain manual-only even after manual
installation. Existing versions, user drafts and runs are preserved. Deleting a project retains
its scenario files as ungrouped entries, following the ordinary project behavior.

For development and tests, the `EFORGE_STUDIO_EXAMPLES_DIR` override points Studio at another
example collection, such as an empty folder; the test suite uses this to keep workspaces isolated.

CLI and native-skill users can browse the same collection without Studio. See the
[example collection guide](../examples/README.md) for locations, editing and contribution steps.

### Workspace storage

**Generated runs folder** selects a separate destination for new generations in the active
workspace; leave it empty to use `<workspace>/runs`. Saving it does not move existing runs,
change their recovery paths or detach their history. Resource forecasts use the same saved
destination. To keep an existing OneDrive scenario library while testing locally, set this
field to `C:\Users\<user>\EvidenceForge\runs`, then save settings before starting a new run.

Use a local disk for active generation and checkpoints. Windows Studio's storage
baseline is local NTFS; OneDrive and other cloud-synced active workspaces/run folders are
unsupported for active use. Large datasets and the creation/deletion of
checkpoint objects can trigger
heavy synchronization, transient sharing conflicts and OneDrive bulk-deletion prompts.
Documents folder backup can redirect the Windows Documents known folder into OneDrive even
when a separate physical `C:\Users\<user>\Documents` folder exists. Studio does not disable
sync safeguards or migrate files automatically. Back up completed bundles and authored work.
Relocating a whole workspace with its Studio history is not currently supported. Selecting
the copied folder registers a different workspace: source files can be rediscovered, but
conversations, validation results, project associations and job history in the private
Studio database remain associated with the original location. Copied run folders are not
automatically reattached to that history, and saved jobs/checkpoints can contain absolute
paths. Preserve the private Studio data and copied files rather than editing database paths
or immutable run metadata manually. Custom run destinations remain
preserved by clean uninstall and should be managed/backed up separately.

For a first run:

1. Import an existing scenario, or use **New scenario** to begin a Codex-assisted conversation.
2. Open its **Environment** tab to inspect systems, users, configuration, and exact pack
   dependencies. Import any missing packs before generation.
3. Validate the scenario and review the resource forecast and available disk space.
4. Start generation from **Generate & Evaluate**, then monitor it there or in **Activity**, which
   groups generations and evaluations into collapsible sections (choose **Views → Timeline** for
   one newest-first list under day headings). Use its filter to show Running, Queued, Needs
   attention or Done. **Clear finished** removes jobs that can no longer continue (completed,
   failed, cancelled, and stopped runs without a checkpoint); running, paused and resumable jobs
   stay. The History menus also offer **Clear completed** for successful jobs only. Neither deletes
   bundles or scorecards.
5. Evaluate the completed run, inspect its scorecard and files, and export the bundle when ready.

A scenario opens on its **Overview**. The readiness strip at the top shows **Author → Validate →
Generate → Evaluate**, each with its current state, and one button for the next useful step, such as **Validate**, **Generate** with its size estimate, **Evaluate** for the latest completed
run, or **Export bundle…**. If an evaluation job fails, the button offers **Re-evaluate**; a failed
acceptance instead opens the run's scorecard, since evaluating again gives the same result. Select a step
to open its tab. The tabs and Overview cards use the same verbs (**Author**, **Validate**, **Generate &
Evaluate**), plus **Environment** for systems, users, configuration and pack dependencies; an
environment problem still becomes the next step. Overview shows each section as an equal-size card;
a card or tab opens that section on its own, and the **Author** card lists your most recent
conversations so you can reopen one directly. While a conversation is open, select the scenario
title in the top bar, or **Back to workspace**, to return to the Overview. The source file path, schema and digests are in **Properties… → Technical details**.

The sidebar lists your projects under **Projects**. Select one to show only its scenarios or packs,
or drag a row onto a project to move it there. **New project** and **Edit project…** can set a
**Default pack for new scenarios**. Codex uses that exact release when authoring a scenario
without a pack selection, unless you request another composition or an inline environment.
You can also explicitly ask Codex to replace a pack in an editable draft. The selection is
written into the scenario YAML so the CLI resolves the same composition.

The **Environment** card shows the scenario's pack selections. Open **Choose packs…** to select
an exact organization release, one or more industry releases, or **Custom (inline)**. An
organization's locked industry dependencies appear in the review. **Review change** shows the
effective environment differences, the authored overrides that still take precedence, and
validation findings. **Apply to draft** saves the composition after a valid review. **Prepare
in chat** opens a draft conversation for changes that need reference repairs or other authored
edits. For a release or legacy scenario, Studio creates an editable draft for that conversation.

Moving a scenario changes its project assignment. If the destination has a different default
pack, the move offers **Review switch** as a separate action. **Duplicate…** lets you choose a
destination project or **Ungrouped**, and you can open the same review after creating the copy.
**Scenarios** open grouped by project and **Packs**
grouped by publisher; use **Views** to sort by name or by most recently updated instead (packs can
also be grouped by project). Select a group heading to collapse or expand it; groups start expanded. **Filter** holds every filter for the current
library, including hidden items and pack type, author, version and location. Related scenario
versions and drafts share a row within their assigned project. Related packs share a row in the
pack library. Select a row's **+N** expander to see its other versions and drafts. An orange
**N draft** badge marks rows that hold unpublished drafts. Library counts reflect the number of
family rows.
**Views** also applies and saves named views of a search, its filters, the ordering and the project.
Studio rescans workspace files when you open a library or return to the app; use **Refresh library**
in the command menu (⌘K) to rescan immediately. Bundles and asset lists use the same Search, Filter
and count toolbar. Scenario conversations open a dedicated chat view. The **Properties…** menu
exposes scenario, pack, and bundle metadata, titles, notes, version history, and validation
provenance.

### Appearance and conventions

Studio follows the macOS light or dark appearance by default. Choose **Settings → Appearance** to
keep it Light or Dark on this Mac; the choice applies immediately to every Studio window. Each library row
shows one status label summarizing validation, generation, and evaluation, such as **Valid**,
**2 warnings**, **Generating**, **Passed · 91**, or **Failed acceptance**. Hover or focus the
label for the full details of each stage.

Every object menu lists its actions in the same order: open and work actions; **Rename…**,
**Duplicate…**, **Move to project**, and **Export…**; **Properties…**, **Reveal in Finder**, and
**Copy path**; **Hide from library**; then removal. Action names mean the same thing everywhere:

| Action | Effect |
|--------|--------|
| **Duplicate…** | Creates an independent copy with its own identity. |
| **New draft** | Creates an editable draft from a published release. |
| **Export…** | Writes a file outside Studio. A confirmation offers **Reveal in Finder**. |
| **Remove from Studio…** | Forgets a library entry, conversation, or history record. Files are kept. |
| **Delete…** | Permanently deletes files after you review what is affected. |

Dialogs close with Esc unless an operation is in progress. Form dialogs do not close when you
click outside them, so typed input is not lost.

## Import scenarios, packs, and bundles

### Scenarios and packs

In **New scenario**, use the arrow beside **Create scenario** to select **Import scenario**.
Choose an authored YAML file or portable `.efscenario` release and review the prepared import.
The YAML import copies nested includes and referenced email corpora, repairs local paths, and
offers supporting Markdown files for selection. The originals remain untouched.

Exact pack versions in the active workspace are reused first. **Source workspaces for missing
packs** can supply copies of required packs; they do not become live dependencies on those
workspaces. Review any changed organization digests or rebound paths before confirming.
Conflicting contents under an existing publisher/name/version cannot overwrite that release.

**Validate prepared scenario** is optional for import. You may import with missing dependencies,
but generation remains unavailable until they resolve. Use the scenario's **Import packs** action
or dependency refresh control after adding them. Source-workspace configuration overlays are not
implicitly copied; the destination workspace's selected configuration applies to YAML imports.

In **Packs**, **Import packs** accepts a portable `.efpack` or copies packs from a source workspace.
Review exact versions, publishers, and dependencies. Published portable releases retain their
frozen content and configuration rather than becoming editable workspace files.

### Generated bundles

**Bundles** groups every run and imported bundle by scenario, each group collapsible; choose
**Views → Newest first** for one list. The **Bundles** page can index complete bundles generated through the CLI or earlier desktop
versions. These imports are read-only: removing one from Studio's index leaves the external
files in place. Incomplete external bundles with checkpoints are not yet importable; Studio-owned
incomplete jobs already appear in Bundles.

## Author, revise, and share

Use conversations to create or revise scenario and pack content. A message sent while Codex is
working waits in the queue; select **Steer now** on a queued message to send it into the running
turn immediately. It returns to the queue if the turn has already finished. **Packs → New** creates either
industry or organization content. **Assets** offers structured editing for supported categories;
Schema 3 draft edits retain the same draft identity. Use **Duplicate…** for a separate identity.

**New scenario** immediately creates a managed Schema 3 YAML scaffold and binds its conversation
to that source. Authoring and resumed conversations edit this exact draft in place. Keep its
`draft.json`, includes and companion files together; moving only the YAML can leave an orphaned
managed receipt.

An untouched scaffold shows **Author: Not started** and **Continue authoring** in the readiness strip. Generate and Publish
remain disabled, and automatic resource forecasts wait until its authored content changes.
This check uses the managed scaffold's content fingerprint, not its inline user/system counts:
pack-based scenarios can obtain their entities from dependencies. Existing unmodified scaffolds
from earlier Studio builds are recognized without rewriting their files. **Validate** remains
available when you want to see the fields still needed.

Publication failures stay inside the publication dialog. Schema failures identify the affected
fields; cancelling closes that review and clears its action error. Source inspection failures and
explicit validation findings remain available separately.

### Missing or moved scenario sources

Studio retains a missing source as **Source missing** instead of discarding its history.
Opening it offers **Locate source** and **Remove from Studio…**. Locating requires the original
draft ID, or identical file bytes for a legacy scenario, and an authored YAML inside the current
workspace. Finish active chats and jobs before reconnecting or removing the entry.

Refresh automatically reconnects one missing Schema 3 draft to one live draft with the same UUID.
It keeps the original library ID, project assignment, conversations, and historical run paths.
Multiple candidates, conflicting project assignments, independent same-name drafts, and active
work require manual resolution. Files and captured generation inputs are never rewritten by
relinking. Draft editing remains distinct from duplicating or creating an independent draft.

**Remove from Studio…** archives the missing registration without deleting YAML, receipts,
generated bundles, saved conversations, or Codex threads. Runs remain in Activity. Conversations
stop appearing under the removed entry; restoring the same original source path and identity then
refreshing recovers its registration and conversation associations.

**Environment** resolves the scenario's current files and shows exact pack versions, digests,
source declarations, merge decisions, and the composed environment. **Choose packs** prepares a
conversation request for you to review and send. Optional project-shared and scenario-private
configuration contexts are selected explicitly and are disabled by default. They also work
through the CLI; see [configuration contexts](reference/configuration-contexts.md).
Environment loads on first expansion and retains its inspection when collapsed and reopened
within the scenario workspace. Changed scenario/dependency/configuration inputs or **Refresh
environment** trigger a new inspection. Progress and the last check time appear in the section
header; refresh failures remain inline.

The scenario workflow runs from **Author** through **Validate**, **Visualize**,
**Generate**, and **Evaluate**. After validation, Studio suggests reviewing the diagram
before a new generation. The review is optional, and you can open the diagram while
diagnosing validation findings.

Validation warns when a firewall uses legacy segment-based visibility. Use authored
routing for new firewall models so log coverage follows traffic the device handles
across its interfaces. Existing scenarios can still generate with legacy visibility.

The **Visualize** tab draws the environment as a network diagram that fits the window. Each
subnet is a card with its name, CIDR block, sensors and hosts. Devices are laid out from the
Internet boundary inward: an edge firewall above the core router, with subnets below the device
that serves them. A device with no subnets of its own, such as a VPN concentrator, sits beside
its parent. A subnet inside a larger declared range is drawn inside that range, and each host
appears once, in its most specific subnet.

When authored routing joins sites with WAN or VPN links, each site gets its own outlined area.
Sites are named after the common prefix of their subnet names, or their first device. With more
than four sites, only the Internet-facing site starts expanded; select a site card to expand it.
Select a site's label to collapse it. A collapsed site shows a summary card and only its links to
other sites; its internal links and sensors return when it is expanded. Internet boundaries sit
above every site, outside them, so they stay visible when a site is collapsed; each declared
Internet link gets its own cloud. Links are long enough for their labels, which stay clear of
the sites and subnets they connect.
Ordinary links use solid gray lines, WAN links blue dash-dot lines and VPN links violet long
dashes. Point-to-point transit subnets are drawn as labeled links with the interface name and
address at each end. An interface named after its subnet shows only its address, such as `.1`.

Scenarios that use the segment-based network model have no declared links. The diagram then
infers them and says so above the map. A dashed line joins a firewall to each subnet in its
policy interface map, and a dotted line to each subnet it only monitors. An Internet cloud labeled
*inferred* appears above the firewall when NAT, `public_cidrs` or a public host address implies
one. Subnets that no modeled device connects are grouped under **Not attached to a modeled
device**.

**Layers → Sensors** shows configured network and IDS sensors, including those inherited from
an organization pack. It stays available even if the scenario exports only web access logs.
Firewalls remain on the map when you hide the layer.

Green **Zeek** chips represent network logs and violet **Snort** chips represent IDS alerts.
A circle marks a TAP and a diamond a SPAN. Chips include the appliance hostname when space
allows. **+N** opens the subnet's full sensor list. Hover over a chip to see the sensor name,
hostname, capture point and configured logs. Select it to highlight the links and subnets it
observes. One appliance can have several chips. Search by hostname to find all its sensors,
or by sensor name to select a particular tool and capture point. A TAP
on an ordinary link can capture all traffic or only Internet traffic. For WAN circuits and VPN
tunnels, place sensors on the termination-side network.

The chip name also identifies the capture in observation overrides. If several chips of
the same tool share an appliance, look under `data/<hostname>/capture-<name>/` for
each capture’s exported logs. A chip can appear without any exported logs.

Host icons follow each host's roles, or its declared type when no roles are set. A host with a
public address (a static NAT address or a routable IP) is marked individually; when its subnet is
summarized, that host is listed by name. Small environments open with every host card visible.
Larger ones open with subnet summaries; select **Show N hosts** in a card to expand it. Very large
subnets show their first 48 hosts on the map and list the rest in the details.

Select any subnet, device, sensor, host, link or Internet boundary for details. The details panel
opens over the map without moving it. It shows addresses, gateways, interfaces, sensors with their
log formats, contained subnets and hosts. Filter a subnet's host list by name, address, operating
system, role or user. Select a host there to show it on the map: its subnet expands, and so does
its site if collapsed.

Use the **Find host, IP or subnet** box above the map, or press `/`, to search hostnames, IP and
public addresses, subnet names and ranges, sensors and devices. A complete IP address also finds
the most specific subnet that contains it, even when no host uses that address. Use the arrow keys
and Enter to choose a match. Choosing it turns on a hidden layer when needed and reveals the item.

Double-click a subnet, or select **Focus subnet** in its details, to zoom in on its hosts.
A breadcrumb shows where you are and leads back to the overview; Escape also returns. Select the
site in the breadcrumb, or double-click a site's label on the map, to fit the whole site; a
collapsed site expands first. While you are zoomed in, a small overview map shows the visible
area; select a point on it, or drag across it, to move the view.

**Visibility** shows what the configured sensors can observe. Output selections and collection
settings determine which logs a run actually produces. Each subnet's outline shows the weakest
coverage for traffic reaching it from other subnets and the Internet. The key distinguishes
protocol logs with IDS alerts, protocol logs alone, IDS alerts without protocol logs,
connection records only, firewall logs only and no coverage. **Unobserved within** marks a subnet whose
own hosts can talk to each other without any network sensor seeing it, as with a TAP on its
uplink. The generation engine's own routing and visibility rules compute this for
the displayed revision, from one representative address in each subnet and one Internet address.
A subnet's or host's details list that traffic under **Network evidence**, grouped the same way,
with a row for traffic within the subnet and one for the Internet. Switch between traffic **to**
and **from** the subnet, and hover over a row to trace its path on the map: the links it crosses,
the devices that forward it, and the sensors that see it. Rows also note flows that are not
delivered, such as traffic a firewall denies. Visibility needs network sensors; it is unavailable
for an environment without them or one that cannot be compiled, such as an incomplete pack.

A firewall's details include its address translation and its policy rules in order, ending with
its default action. A firewall with six or more rules has a filter: type text or a port number, or
a full IP address to find the rules that apply to it through its subnet, a range, `any` or
`external`. Filtered rules keep their place numbers in the policy.

Select the export button to save an image of the map exactly as shown, with its current zoom,
collapsed sites, layers and selection, as a PNG; fit or focus the view first to choose what it
includes. Its menu can copy the same image to the clipboard instead. The toolbar reads from view
controls to actions: **Layers**, the **Topology** and **Visibility** lens, search, the item's name,
then **Ask** (about this diagram), **Refresh environment**, export and expand. It stays on one row,
shortening the search box and the name first, and wraps only in a narrow window.

After an Author edit, the diagram notes what changed since the revision you last viewed in this
Studio session: added and changed subnets, hosts, sensors and devices are outlined, and removed
ones are listed. Hide the outlines or dismiss the note when you are done.

A warning mark on a subnet, device, sensor or host means the environment has a finding about it.
Select the item to read the finding in its details. The findings list below the map links to each
item it can show. **Layers** shows or hides sensors and hosts, and can add the **Firewall
policy scopes** overlay, which outlines subnets that share a firewall policy interface. Hover over
the info icon beside each layer for a description. Firewalls and routers are always shown.
Drag the canvas or use the arrow keys to pan. With focus in the diagram, scroll the mouse wheel
to zoom around the pointer. The zoom controls in the corner include **Fit to view**. The expand
button fills the Studio window and focuses the canvas for wheel zoom. Press Escape to close the
details or return to the tab.

Use **Ask about this diagram** to open an Author draft with the full topology for the displayed
revision, including authored routing and the firewall scope setting. **Ask about this** in the
details panel also identifies the selected item. The draft
includes a thumbnail of the current viewport by default. Clear **Include current view** to send
the topology without the image.

An organization pack's **Visualize** tab follows **Validate & Release** and shows the
selected version or draft's environment fragment. Open a consuming scenario to see its
composed environment.

### Drafts and local releases

New authored content uses Schema 3 drafts. Earlier scenario schemas 1/2 and pack schema 2 remain
readable. Use **Upgrade to latest schema** to prepare a separate upgraded draft, or **New draft**
to revise an existing release. Published originals are immutable.

When you open a draft in a synced folder, Studio may show **Checking files…** while the sync
client holds temporary hard links. Studio waits up to 15 seconds across the whole draft,
then verifies the files again once the links clear. If a file stays linked, the workspace
shows an error. Select **Retry** after syncing finishes to check the existing draft.

After publication, existing conversations keep their history and become **read-only discussions**
of the published version. New conversations on that version also allow questions without creating
a draft. To make changes, select **New draft**, then start a **new conversation** on that draft.
Chat keeps a short read-only warning visible for published discussions; editable drafts have no
publication-origin notice. **New draft** is available in the item's workspace, outside chat.
The same workflow applies to scenarios, industry packs and organization packs. Unmanaged legacy
sources can be discussed; adopt them with **New draft** before assisted editing.

Studio applies and verifies Codex's sandbox on every message. Discussion commands cannot write
files or change permissions, including on the completed draft referenced in earlier messages.
Editable conversations can write only inside their active managed draft container and a private
scratch folder that their temporary-file variables point to (`.eforge/tmp/chat/` in the
workspace), which Studio deletes when you remove the conversation. Permission
escalation, network-enabled shell commands, hooks, plugins and external MCP tools are disabled in
Studio chats. If Codex cannot confirm the required protection, Studio refuses to send the message.
Validation, generation and evaluation remain available through the workspace controls.

Chat uses `eforge validate --no-record` to check the current source without writing
project-level validation receipts outside its permitted folder. Use Studio's **Validate**
action to retain provenance for the exact current inputs. Ordinary CLI validation still
retains receipts by default. Unavailable Windows paging-file counters are budgeted as zero
free swap; they do not prevent scenario validation. Bundled Windows resources use long-path
access without requiring a change to the computer's long-path policy.

Studio checks publisher setup when it connects to the local helper. If no identity is
configured, a startup notice offers **Set up publisher** or **Later**. The same setup is
available under **Settings → Workspace**. Enter a publisher ID (lowercase letters,
numbers and hyphens) and a display name. **Global** is the default scope and is shared
with the CLI across your workspaces; **This workspace** saves an override for the
current workspace. Once configured, **Edit publisher** lets you revise the ID or
display name at either scope. Switching scope loads the identity saved there; a
workspace identity continues to override Global in that workspace. **Save changes**
updates the chosen scope, while **Cancel** discards your edits. Changes set the
default for new artifacts and drafts without a publisher. Drafts with an explicit
publisher and published releases keep their recorded identity. The identity is a
release namespace, not verified authorship. Creation, validation, generation and
evaluation remain available before setup, but publication requires it. This check
reads only the small local publisher configuration files on all platforms.

The publication dialog pre-fills the next unused patch version for the publisher and
artifact, starting at `1.0.0`. You can edit it before publishing; the label is not
reserved until publication succeeds.

**Publish locally…** validates a draft, lets you review its release version and warnings, and
freezes its sources, supporting assets, dependencies, and effective configuration. Publication
creates a release in the local workspace; it does not upload to GitHub or a remote registry.
The release replaces its completed draft in the library, keeping the same project assignment,
conversations and links to earlier runs. Use **New draft** on the release to revise it; publishing
that revision creates another immutable version. Independent drafts remain available. Libraries
show one row per scenario or pack, headlined by the latest published version. Select the row's **+N**
expander in **Scenarios** or **Packs** to reveal its drafts and older versions.
Open an older version's row to inspect it, discuss it read-only, run it or create a new draft.
The toggle appears when the current library filters include multiple published versions in the
same family; it does not change their files or dependency references.
Publish required pack dependencies before publishing a scenario that depends on them. If files
change after review, refresh the review before confirming.

**Export release…** creates an `.efscenario` or `.efpack` for import into another workspace.
These archives include authored content and its required closure, but exclude generated logs
and checkpoints. Use a bundle ZIP export when sharing generated evidence. The same operations
are available through the CLI and native chat skills; see the
[authored artifact lifecycle reference](../commands/eforge/references/artifact-lifecycle.md).

### Permanent deletion

Scenario and pack menus offer reviewed deletion. Inspect the selected source, files, and
relationships before confirming. Scenario deletion can optionally include its dedicated files,
verified owned runs, evaluations, and private job inputs. Shared packs are deleted separately.

**Delete version…** for a workspace pack lists its direct and indirect dependents. Accepting that
warning permits deletion and may leave consumers needing repair. Inspection errors or active
work can block removal; bundled engine packs are protected. A changed review must be refreshed.

Deletion is permanent and retains no recovery copy. Export or back up content first if you want
to retain it. Other versions, captured inputs, self-contained releases, and externally exported
files remain available unless explicitly included in the deletion review. Upgrade-recovery
backups do not provide an undo for deletion.

## Generate, evaluate, and inspect

Before a large run, open **Generate & Evaluate → Forecast** and refresh it to check current machine capacity.
Forecasts show estimated output size, peak memory/disk requirements, and warnings. They are
cached across restarts; they do not replace validation or reserve capacity for other jobs.

Clicking **Validate** shows a spinner and temporarily hides earlier findings.
When the check finishes, the findings return and the check time updates even if the
findings are unchanged. Findings are grouped into **Errors**, **Warnings** and **Info**, each
collapsed with its count; select a group to read its findings. If validation cannot finish, the
failure message appears inline with any previous results labeled separately.

Pack validation and Environment refresh use the same spinner and check-time feedback.
Library refresh keeps the list visible; a refresh started from the command menu confirms completion. Resource-forecast and
log refreshes retain the previous estimate or preview, label it while updating, and
show failures inline. Import review and optional prepared-scenario validation hide
superseded findings while checking; reviews show **Ready to import** or **Needs attention**.
A failed review refresh requires a fresh review before confirming import.

Queued generation captures self-contained resolved inputs, including exact packs, includes,
selected overlays, and embedded corpora. Later authoring affects new runs only. **Regenerate**
uses the current scenario; checkpoint resume continues the original captured run. Checkpoint
cadence defaults to 24 simulated hours and can be changed for new runs in Settings. Studio
requires matching generation fingerprints and runtime environments. When either differs, the
job reports both engine versions and explains how to continue with the original engine and
runtime or regenerate in a new bundle.

Studio compares each run's captured content with the current scenario, not its file bytes. A run
generated from a draft stays current after you publish that draft unchanged, because publishing
only adds release metadata. A run of another published version keeps that version's badge with no
warning; the readiness strip then shows **Generate** as not yet run for the current version. A run
from a draft whose content has since changed shows **Inputs changed**, since drafts have no
version to label it with.

### Inspect a run

Open **Generate & Evaluate** and click a run row to expand its details directly below it.
Click the same row again to collapse it. With the row focused, **Enter** or **Space**
does the same thing. You can keep several runs open, each on its own tab.

The list shows the newest submission first, with its captured revision, outcome, evaluated
record count and size. Progress appears while work is underway. The row keeps the main
evaluation score even when you view a saved comparison below it. Expanding a run reads
saved results without starting an evaluation.

- **Evaluation** opens first for completed generations. The verdict, score and links to
  findings appear above **Records by source**. A run without a saved report offers **Evaluate**.
- **Files & Sources** opens the source breakdown by default. **View files** opens the folder
  tree. Choose **Export bundle…** to save a ZIP. A file count describes files on disk, while
  record counts come from the selected evaluation.
- **Run Details** opens first for unfinished generations. Check progress, recovery options,
  the captured inputs and the generation log here. **Technical details** contains the run ID
  and a copyable bundle path. The options menu also offers **Copy path** and **Properties…**.

Studio retains the latest readable evaluation under the run's captured settings. An interrupted
evaluation preserves the previous score. A completed evaluation under those settings replaces it
even if required checks fail. Studio keeps policy comparisons in separate history entries.

When generation reports an error, **Activity** shows the failure and message while the worker
cleans up. **Stop** remains available during cleanup.

If generation stops, open the run in **Generate & Evaluate** or expand it in **Activity**.
A recorded CLI error appears in the run details. **View log** shows its captured output and **Refresh log**
updates the preview. Long logs show their last 32 KiB with a copyable path to the full
file. A **Stopped** status means the process exited without a completed bundle; it
can result from an error or interruption. Studio cannot infer a cause when the process
left no error message. Validation checks the inputs; it cannot guarantee that the
installed runtime will finish generation. Preserve partial output and use **Resume**
when offered, or **Regenerate** for a new run after correcting the reported problem.

### Edit evaluation criteria

Open **Evaluation criteria** on the **Author** card or select **Properties… → Evaluation
criteria** on a scenario, industry pack or organization pack. Filter by role or choose
**Customized here** to see only the checks declared at that scope. Expand a check to see
its role, the minimum and aspirational scores out of 100, and any native references. For
example, **Volume adequacy** uses background records per campaign record. The scoring
curve shows the corresponding cutoffs when a single measurement maps directly to a score.

Each field inherits independently from EvidenceForge defaults, industry packs, the
organization pack and finally the scenario. Peer industries must agree. Choose **Override**
to set a value here, even if it equals today's inherited value. **Inherit** removes that
field’s override. **Restore inherited check** removes all overrides on that check at this
scope. To re-enable a check that a pack turns off, override **Role** and choose **Required**
or **Advisory**. Record schema conformance and format constraints always require 100/100.

Use **Save properties** to write the draft. Studio verifies both the source revision and
the inherited settings before saving. If another edit changed them, reopen Properties to
review the new values. Published and legacy sources are read-only. Create an editable draft
to change them. You can also author the same settings through chat.

### Preview using saved measurements

In a scenario, expand a check and choose **Preview using saved measurements**. Select a
generation with a saved main evaluation. The preview updates as you edit. It reads the
report only and leaves the draft, logs and history unchanged. It estimates one check,
without issuing an overall score or acceptance verdict.

| Label | Meaning |
|---|---|
| **Compatible** | The saved run’s inputs match and Studio can use the recorded measurement or score. A future generation can still differ. |
| **Potentially affected** | The proposed criteria, scenario inputs, packs or evaluator version differ, or Studio cannot verify the context. Read the reason beside the label. |
| **Re-evaluation required** | The report lacks the information needed to calculate this check reliably. Other checks can still be previewed. |

A role or minimum can often be applied to a saved score. A changed scoring reference needs
enough measurements to reproduce the original score with the same evaluator version. For
example, two request counts can support a new volume target. A mean across several users
cannot reproduce each user’s burstiness score. Turning on a check that was off also needs
a full evaluation. No preview automatically queues one.

### Read the saved scorecard

The verdict describes the required checks. The overall score summarizes the measured
pillars. A high score can accompany a failure when a required check misses its minimum or
lacks evidence. A low advisory score can accompany a pass. Select a finding to open the
corresponding check.

**Records by source** is the first expandable row. It shows total records and the number
of sources even when closed. Expand it to see the highest counts first. If a historical
report lacks source counts, Studio says so without estimating them from files.

Each pillar expands in place. Open several to compare them, or choose **Required** or
**Needs attention** to open just the matching checks. **All checks** restores the previous
expansions. Filters leave every recorded score and the verdict unchanged.

Within a pillar, required failures come first, followed by advisory misses and missing
evidence. Read the decision, score out of 100, minimum, observed units, denominator and
reference together. **Scoring details & sources** gives the aspirational score and the
origin of each setting when available. **Off** excludes a check from scoring.
**Inapplicable** means the check does not apply to this evidence.

For reports with workflow data, **Workflow completion** shows how many required
occurrences and follow-ons succeeded. Expand it to see missed starts, missed milestones,
follow-on outcomes, and the recorded reasons for deferrals and abandonments.
Unmet requirements block acceptance without changing the weighted score.

Historical reports retain their recorded verdicts. Unavailable thresholds stay unknown.
**Other recorded checks** preserves criteria without a matching pillar.
**Additional findings** contains saved messages that the linked checks do not already explain.

New runs capture the saved declarations. A **Criteria changed** label indicates that Studio
verified matching generation inputs but found different evaluation settings. The run's
headline continues to describe its captured criteria.

Under **Generate & Evaluate**, select **Evaluate** or **Re-evaluate** on a completed run.
Both full evaluation options read the original logs and can take a long time.

- **Re-evaluate with captured criteria** uses the settings stored in the bundle. Bundles
  without evaluation settings use the installed defaults. Completing this evaluation
  replaces the main scorecard.
- **Compare with current draft criteria** is available for a matching draft. Save your
  edits first. Studio snapshots that draft's criteria when the comparison is queued. The
  generation still supplies the actors, baseline intensity, time window, logs and ground truth.
  The result appears separately under **Viewing** in the run and as a comparison in **Activity**.

For example, Lab 1.1's main evaluation scored **77.63/100**. The volume check recorded
5,285 ÷ 560 requests, or **9.4375:1**. Its captured 200:1 reference gave **0/100** for this
advisory check. The required checks passed. The comparison with the revised draft used a
10:1 reference, yielding **88.75/100** on the same volume measurement. Its overall score
was **95.38/100** with all of that draft’s criteria applied. The preview displays the
individual check result. Only a full evaluation produces the overall score.

Use **Viewing** to select a saved result. **Compare results** pairs the main report with the
selected comparison, or with the newest readable comparison if you start from the main
report. This reads saved reports only. **Changed checks** lists failures and score changes
first. **Show all checks** includes unchanged checks. **View scorecard** returns to the
selected report. Studio warns when the evidence digest or evaluator version differs or
cannot be verified. **Technical details** shows the recorded identifiers.

The evaluation API accepts `generation_id` for the main scorecard
and adds `policy_scenario_id` for a separate comparison. The
[evaluation guide](evaluation.md#compare-two-policies-on-the-same-evidence) includes the
equivalent CLI command and explains fingerprints.

### Large evaluations

Studio and the CLI evaluate full datasets without fixed corpus byte, file, or record-count
ceilings. The evaluator keeps small working sets in memory and automatically spills growing state
to private temporary SQLite storage. Generation and evaluation remain separate operations.

The default working-state spill threshold is 256 MiB. This is not a total process RSS limit:
Python, scenario metadata, individual records, and SQLite also need memory. Large inputs need
additional scratch disk space and processing time. CLI users can select `--memory-budget-mib`
and `--scratch-dir`; Studio uses the same engine defaults. See [evaluation resources](evaluation.md).

The old **Allow large evaluations** setting is removed through the normal backed-up settings
upgrade. Already captured commands using `--allow-large-evaluation` remain accepted; the flag is
a deprecated compatibility option. Per-record, path-safety and bundle-integrity checks remain.

### macOS generation completeness

The native macOS process census is a generation-time safeguard. Its receipt remains in
`GROUND_TRUTH.json.macos_native_coverage`; new evaluation reports and scorecards omit the
duplicated census, macOS-only host process counters and implementation coverage notes.
The host log profile uses the same source-inventory fields across platforms.

Inspect native ES/ULF/history files in the run's file browser and consult
[Mac scope and limits](macos.md) when interpreting them. A passing evaluation covers its
declared checks; it does not establish a complete population of real background tasks or
complete filesystem capture. A complete native process request still requires qualified
launch/metadata paths during generation.

### Closing and reopening Studio

Closing a window applies the configured job and authoring-turn policies. **Continue in
background** lets app-owned work proceed; reopening Studio reconnects to it. **Checkpoint and
pause** saves a recovery point for checkpoint-enabled generation, and evaluations follow their
configured finish/restart policy. Terminal CLI processes are not controlled by these policies.
Before copying data or replacing an app build, stop active authoring, hold queued work, and finish
or pause jobs rather than assuming that closing a window stops them.

## Workspace and saved Studio data

Authored YAML, packs, overlays, portable releases, and generated bundle contents remain files.
Studio's SQLite index records projects, library organization, conversation associations, and jobs.
Workspace content and private app data are both needed to preserve the full Studio experience.

| Data | Location or scope |
| --- | --- |
| Workspace | Your selected folder, including `scenarios/`, `runs/`, packs and hidden `.eforge/` content |
| Custom run destinations | Output folders selected outside the workspace; back these up separately |
| Settings and library/job database, macOS | `~/Library/Application Support/EvidenceForge/settings.json` and `studio.sqlite` |
| Private runtime and layout, macOS | `~/Library/Application Support/EvidenceForge/` |
| Captured generation inputs and helper state, macOS | `~/Library/Application Support/EvidenceForge/state/` |
| Upgrade-recovery packages, macOS | `~/Library/Application Support/EvidenceForge/studio-upgrades/` |
| Logs and disposable cache, macOS | `~/Library/Logs/EvidenceForge/` and `~/Library/Caches/EvidenceForge/` |
| Settings, Linux | `~/.config/evidenceforge/settings.json` |
| Library/job database and private runtimes, Linux | `~/.local/share/evidenceforge/studio.sqlite` and `~/.local/share/evidenceforge/runtimes/` |
| Captured generation inputs, helper state and logs, Linux | `~/.local/state/evidenceforge/`; helper log is `service.log` |
| Upgrade-recovery packages, Linux | `~/.local/share/evidenceforge/studio-upgrades/` |
| Disposable cache, Linux | `~/.cache/evidenceforge/` |

Linux paths above use the default XDG directories. `XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
`XDG_STATE_HOME` and `XDG_CACHE_HOME` override their corresponding roots. For a complete Linux
profile backup, include its configuration, data and state directories as well as the workspace;
copying only the app-data folder omits separately stored settings and job inputs.

Settings has actions to open the workspace, app-data folder, and logs. A developer override such
as `EFORGE_STUDIO_HOME` changes the private locations; use the folders shown by the running app.
Each OS account has its own private data and helper. Multiple windows for one profile share its
settings, selected workspace, queue, and generation limit. Keep private data restricted to its
owning account. Codex owns conversation histories and authentication separately; Studio records
their associations and thread IDs.

### Closing Studio and helper lifetime

Quitting Studio explicitly notifies the helper that this application has detached. When the
last application exits, an idle helper exits promptly. Under **Continue in background**, it
finishes running jobs and eligible queued work, then exits automatically. Existing pause/stop
quit settings still control how jobs are handed off. Reopening Studio while work continues
reattaches to the helper and cancels its pending exit; the next quit starts that process again.
Native app process identity and renderer heartbeat leases provide fallback when an app crashes
or its exit notification cannot be delivered. Native identity includes process creation time
to prevent a reused PID from retaining ownership.

All desktop platforms use Studio's branded About window with the product version and build. The sidebar also shows the version under **Settings**, and selecting the logo returns to
**Scenarios**.
On Linux, choose **File → Quit EvidenceForge Studio** or press **Ctrl+Q** to quit; the window's
close button uses the same job handoff. On macOS, use the application menu or **Cmd+Q**.

The helper appears as a Python process, typically `python3.12` on Linux. Identify it by its
command line, which contains `-m evidenceforge.studio.bootstrap --serve`; a Python process name
alone does not distinguish it from unrelated tools. The native Studio executable is
`evidenceforge-studio`. Normally use Studio's Quit action and allow jobs to finish instead of
stopping the helper directly.

## Backup and restore

### Make a routine backup

Use your normal filesystem backup process for both workspace content and private Studio data.
A portable authored release is useful for sharing, but does not contain conversations, Studio
settings, job records, generated logs, or checkpoints.

1. Finish or pause active generation, let evaluations finish or stop them, stop active authoring,
   and hold queued jobs. Also stop terminal processes that are writing the selected workspace.
2. Close all Studio windows and allow the idle helper to exit. Closing under **Continue in
   background** while work remains active does not make a consistent offline backup. Confirm
   the helper and its workers are no longer running before copying private state.
3. Copy the complete workspace, including hidden `.eforge/` directories and any checkpoint
   directories within run folders. Include custom output locations and referenced source files
   outside the workspace where applicable.
4. Copy the complete private app-data folder, preserving permissions. This includes settings,
   `studio.sqlite`, any accompanying SQLite WAL/SHM files, private input snapshots, layout markers,
   and `studio-upgrades/`. Keep related state together instead of copying only the database.
5. Record the app version and original workspace/output paths with the backup. Back up Codex's
   own data separately if you need its histories; do not include credentials in shared exports.

Logs can help diagnose a problem. Disposable caches and installed runtime copies are not
substitutes for workspace and Studio-state backups. There is no general filesystem-backup wizard
in Studio; these steps use your backup tool after application activity has stopped.

### Restore a routine backup

Stop Studio, its helper/workers, authoring, and other writers as for backup. Preserve the current
workspace and private profile separately before attempting a restore.

Restore matching workspace and private data from the same snapshot, using the same OS account
and original paths and preserving private permissions. Saved settings, jobs, and library entries
can contain absolute paths; moving a backup to another account or machine is not an automatic
migration. Use portable authored releases and bundle exports for transferring content between
workspaces instead of copying another account's private profile.

Restore complete directories rather than merging database/settings files from different dates.
Open the same or a compatible newer application and review any state-upgrade prompt. Inspect
restored runs and verify their checkpoints before resuming; a restored job record does not mean
its worker is still running. Do not open older applications against newer state they cannot read.
Keep the pre-restore copy until you have checked the workspace, library, and retained runs.

### Automatic upgrade backups and recovery

When a Studio state upgrade needs confirmation, **Continue with upgrade** creates and verifies
a recovery package before changing the affected state. Packages live in `studio-upgrades/`
beneath the private app-data directory, and the notice after a successful upgrade names the
recovery-package path.

These backups cover affected Studio database/settings/layout state. They preserve library,
project, conversation associations, and job metadata, but do not recursively copy scenarios,
packs, generated bundles, immutable run inputs, checkpoints, or Codex's own history. They are
upgrade-recovery packages, not full project backups. All unresolved packages and the newest three
completed packages are retained; already-current launches do not create another backup.

After a failed or interrupted upgrade, use **Retry upgrade** or, when offered,
**Restore previous UI state**. Restoration verifies the package and leaves Studio in maintenance
mode. You may retry preparation or close Studio and reopen a compatible previous app. Restoring
state does not install an older application. Active workers, authoring, or independently changed
files can prevent recovery until the reported conflict is resolved.

Built-in restoration is available before normal use resumes after a failed/interrupted upgrade.
It is not a rollback control after a successful upgrade and subsequent edits. For manual recovery
from an older package, retain its manifest/journal and follow the
[state upgrades and recovery reference](studio-state-upgrades.md#contracts-and-package-locations).

## Updates and runtime retention

Before replacing the app, finish or pause generations/evaluations, hold queued work, stop active
authoring, and close all windows. Allow the helper to exit before changing builds.

- On macOS, replace the app in Applications and open the new build.
- On Linux, verify the new AppImage's checksum, make it executable, and replace the old image
  or keep the new one in your chosen folder. Launch the new image directly once so its managed
  application-menu launcher points to that file. Existing dock/menu entries otherwise continue
  to open the old path.

Workspaces and private data are stored outside the application bundle or AppImage. Make a routine
backup before an update, and review any requested state upgrade before continuing.

Runtime cleanup runs after successful startup, after background work finishes, and hourly while
Studio is open. It keeps the current runtime and the previous successfully launched runtime for
30 days after replacement. Change **Settings → Workspace → Keep previous app runtime (days)**
to adjust the rollback period (0–3650 days); zero disables the extra retention period. Other
unused runtimes have a 24-hour grace period. Runtimes still used by a launcher, helper, worker,
or active Codex authoring are retained regardless of age.

If cleanup cannot prove that removing a runtime is safe, Studio keeps it and displays the folder
and reason, grouping folders that share the same problem. Cleanup retries at startup, after
background work finishes, hourly, and when retention settings are saved; it does not stop
processes. A persistent inspection or filesystem restriction must be resolved before retries
can succeed. Normal protected Linux session utilities do not require elevated access for cleanup;
unknown process ownership or insufficient evidence about a possible runtime user still prevents
removal. Authored/imported content,
conversations, bundles, and state-upgrade backups are outside runtime cleanup. Keeping an old
runtime does not undo a state migration or restore deleted content.

For launching or building from a checkout, see
[development setup and build/test instructions in CONTRIBUTING.md](../CONTRIBUTING.md#development-setup).
Product release preparation and installer publication are documented separately in
[release instructions](releases.md).

### Ground-truth evaluation and visibility

Schema-5 bundles show five equally weighted pillars (20% each). Ground Truth Agreement is
required at 95% by default. Its saved policy gives the effective role and minimum.
Expand **Ground Truth Agreement** once to see its decision, minimum and diagnostic
categories together. The pillar shows the score to two decimal places and distinguishes
unique defective checks from diagnostic messages. The categories appear below the totals,
each initially collapsed with its colored icon, description, counts and help visible. Expand
a category for its defective checks, then expand a check for related messages, evidence and
timing details. A single search box matches category names, actions, occurrences, sources, rules
and evidence. Category headers show the matching counts. Existing help icons explain scoring,
categories and coverage. Labels accompany colored icons. A passing agreement score can still
have defective checks. Multiple messages can describe one defective check; the score averages
the per-action agreement scores with equal weight.

Studio shows up to 100 representative messages, with complete totals and explicit truncation.
Category/search counts describe the displayed examples when the report is truncated. New
evaluations give related messages an exact check ID; earlier reports group their available
action/occurrence/source/format identities and disclose that limitation. **Export report…** (JSON) gives
complete per-action counts and the same bounded examples; it is not a complete findings export.
Historical feature-bundle verification limitations are displayed explicitly. Legitimate
zero-check actions score 100% explicitly.

The new presentation works with saved evaluations without re-evaluating them. Re-evaluation
applies evaluator fixes and adds exact diagnostic check IDs to a new report. Generation fixes
and newly captured ground-truth provenance require a separate fresh generation followed by
evaluation; re-evaluation cannot repair the original evidence or reconstruct uncaptured facts.
Keep the original run for comparison. Historical report JSON remains available unchanged.

The macOS process census is not a separate scorecard section or duplicated in new evaluation
JSON. The host log profile uses the same source-inventory fields for every platform, without
macOS-only process statistics or coverage notes. The macOS generation-time completeness guard
and receipt in `GROUND_TRUTH.json` remain: this census includes all modeled processes, while
agreement scoring covers authored actions and their consequences.
Legacy schema-3/4 reports retain their four pillars and original weights and show a coverage
limitation. Visibility validation now warns about important typed facts that no relevant source
can record; optional source gaps and generic sensor coverage notes are informational.
