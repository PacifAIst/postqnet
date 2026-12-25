@rem Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
@rem Licensed under the Business Source License 1.1 (BSL-1.1).
@rem See LICENSE file in the repository root for full terms.

@echo off
rem Installs PostQNet for this Windows user. Runs install.ps1, because Windows
rem does not start .ps1 files with a double-click.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
