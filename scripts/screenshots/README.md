# Elevated Execution Screenshot Harness

Reproducible screenshot capture and verification pipelines for the side panel and WinForms Click-1 modal dialogs.

## Recapturing Assets

Run both scripts from the repository root to regenerate the Dark and Light PNG assets in the assets directory:

```powershell
node --import=./shared/test/mockSidecarLoader.mjs scripts/screenshots/capture-screenshots.mjs
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\scripts\screenshots\Capture-ModalScreenshots.ps1
```

Both scripts support theme filtering (`dark`, `light`, or `both`) and custom output directories. The panel script also accepts a pixel scale factor.

## Verification Mode

Pass `--check` to the panel script or `-Check` to the modal script (invoked by `ScreenshotCheck` and `ScreenshotModalCheck` in `tests/Run-ProgrammaticChecks.ps1`) to validate layout, DOM state, theme tokens, and PNG encoding in memory without modifying files on disk or showing windows on the desktop:

```powershell
node --import=./shared/test/mockSidecarLoader.mjs scripts/screenshots/capture-screenshots.mjs --check
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\scripts\screenshots\Capture-ModalScreenshots.ps1 -Check
```

## Editing Fixtures

Panel showcase state (active request, queued item, and live audit entries) is stored in `scripts/screenshots/mock-data.json`. Modal request metadata and preview content are stored in `scripts/screenshots/mock-modal.json`. Keep all fixture values sanitized without host-specific paths or personal identifiers.
