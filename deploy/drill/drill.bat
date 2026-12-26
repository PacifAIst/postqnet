@rem Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
@rem Licensed under the Business Source License 1.1 (BSL-1.1).
@rem See LICENSE file in the repository root for full terms.

@echo off
rem The interception drill. Double-click it on your Windows PC. Runs drill.ps1,
rem because Windows does not start .ps1 files with a double-click.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0drill.ps1" %*
