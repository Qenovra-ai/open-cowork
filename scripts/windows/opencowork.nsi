; OpenCowork Windows Setup Installer (NSIS MUI2)
; Builds a per-user installer requiring NO administrator UAC prompt.
; Expects STAGE_DIR (extracted opencowork-desktop-<version>-windows-amd64) and APP_VERSION.

!ifndef APP_VERSION
  !error "APP_VERSION must be defined via /DAPP_VERSION=x.y.z"
!endif
!ifndef STAGE_DIR
  !error "STAGE_DIR must be defined via /DSTAGE_DIR=..."
!endif
!ifndef OUT_FILE
  !define OUT_FILE "OpenCowork-Setup-${APP_VERSION}-windows-x64.exe"
!endif

!include "MUI2.nsh"

Name "OpenCowork ${APP_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\OpenCowork"
InstallDirRegKey HKCU "Software\OpenCowork" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
Unicode true

VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "OpenCowork"
VIAddVersionKey "CompanyName" "Qenovra-ai"
VIAddVersionKey "FileDescription" "OpenCowork Desktop Setup (${APP_VERSION})"
VIAddVersionKey "FileVersion" "${APP_VERSION}.0"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "Apache-2.0 License"

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Launch OpenCowork"
!define MUI_FINISHPAGE_RUN_FUNCTION "LaunchOpenCowork"

Function LaunchOpenCowork
  ExecShell "open" "$INSTDIR\Start-OpenCowork.cmd"
FunctionEnd

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${STAGE_DIR}\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "OpenCowork Desktop" SecMain
  SetOutPath "$INSTDIR"
  File /r "${STAGE_DIR}\*.*"

  WriteRegStr HKCU "Software\OpenCowork" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\OpenCowork" "Version" "${APP_VERSION}"

  ; Add/Remove Programs entry (per-user HKCU)
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork" "DisplayName" "OpenCowork ${APP_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork" "Publisher" "Qenovra-ai"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork" "NoRepair" 1

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu & Desktop Shortcuts
  CreateDirectory "$SMPROGRAMS\OpenCowork"
  CreateShortcut "$SMPROGRAMS\OpenCowork\OpenCowork.lnk" "$INSTDIR\Start-OpenCowork.cmd" "" "$INSTDIR\bin\opencowork-broker.exe" 0
  CreateShortcut "$SMPROGRAMS\OpenCowork\Uninstall OpenCowork.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\OpenCowork.lnk" "$INSTDIR\Start-OpenCowork.cmd" "" "$INSTDIR\bin\opencowork-broker.exe" 0
SectionEnd

Section "Uninstall"
  Delete "$DESKTOP\OpenCowork.lnk"
  Delete "$SMPROGRAMS\OpenCowork\OpenCowork.lnk"
  Delete "$SMPROGRAMS\OpenCowork\Uninstall OpenCowork.lnk"
  RMDir "$SMPROGRAMS\OpenCowork"

  RMDir /r "$INSTDIR\bin"
  RMDir /r "$INSTDIR\sidecar"
  Delete "$INSTDIR\Start-OpenCowork.cmd"
  Delete "$INSTDIR\Start-OpenCowork.ps1"
  Delete "$INSTDIR\README-WINDOWS.txt"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenCowork"
  DeleteRegKey HKCU "Software\OpenCowork"
SectionEnd
