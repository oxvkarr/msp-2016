Unicode true

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!insertmacro GetParameters
!insertmacro GetOptions

!ifndef OUTDIR
  !define OUTDIR "..\dist"
!endif

!define APP_NAME "MSP 2016"
!define APP_EXE "MSP.exe"
!define APP_VERSION "1.0.0"
; Brak domyslnego publicznego adresu: archiwum klienta jest prywatne.
; Zrodlo (kolejnosc): /URL=<adres> z linii polecen, albo plik MSP-2016-Slim-win64.7z obok instalatora.
!ifndef APP_URL
  !define APP_URL ""
!endif
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\MSP2016"

Name "${APP_NAME}"
OutFile "${OUTDIR}\MSP-2016-Setup.exe"
InstallDir "$LOCALAPPDATA\MSP 2016"
InstallDirRegKey HKCU "Software\MSP2016" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
SetCompressorDictSize 16
ShowInstDetails show
ShowUninstDetails show

!define MUI_ABORTWARNING
!define MUI_ICON "${__FILEDIR__}\msp.ico"
!define MUI_UNICON "${__FILEDIR__}\msp.ico"
!define MUI_WELCOMEPAGE_TITLE "Instalacja MSP 2016"
!define MUI_WELCOMEPAGE_TEXT "Instalator zainstaluje klienta MSP 2016 (ok. 60-80 MB) w wybranym folderze. Konta i postepy sa przechowywane na serwerze.$\r$\n$\r$\nZamknij gre przed instalacja.$\r$\n$\r$\nKliknij Dalej, aby kontynuowac."
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Uruchom MSP 2016"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "Polish"

Section "MSP 2016" SecInstall
    SectionIn RO
    SetOutPath "$INSTDIR"
    SetOverwrite on

    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File /oname=$PLUGINSDIR\install.ps1 "${__FILEDIR__}\install.ps1"
    File /oname=$PLUGINSDIR\7zr.exe "${__FILEDIR__}\7zr.exe"

    ; Zrodlo archiwum: /URL= -> plik obok instalatora -> APP_URL z kompilacji
    ${GetParameters} $R0
    ${GetOptions} $R0 "/URL=" $R1
    StrCpy $R2 "$EXEDIR\MSP-2016-Slim-win64.7z"
    ${If} $R1 == ""
        ${If} ${FileExists} "$R2"
            StrCpy $R1 "$R2"
        ${Else}
            StrCpy $R1 "${APP_URL}"
        ${EndIf}
    ${EndIf}
    ${If} $R1 == ""
        MessageBox MB_ICONSTOP|MB_OK "Brak zrodla klienta.$\r$\n$\r$\nUmiesc plik MSP-2016-Slim-win64.7z obok instalatora albo uruchom: MSP-2016-Setup.exe /URL=<adres archiwum>"
        Abort
    ${EndIf}

    DetailPrint "Instalacja klienta MSP 2016..."
    nsExec::ExecToStack 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\install.ps1" -Url "$R1" -OutDir "$INSTDIR" -SevenZip "$PLUGINSDIR\7zr.exe"'
    Pop $0
    Pop $1

    ${If} $0 != "0"
        MessageBox MB_ICONSTOP|MB_OK "Nie udalo sie zainstalowac MSP 2016.$\r$\n$\r$\n$1$\r$\n$\r$\nKod bledu: $0"
        Abort
    ${EndIf}

    File /oname=$INSTDIR\msp.ico "${__FILEDIR__}\msp.ico"

    WriteUninstaller "$INSTDIR\Uninstall.exe"

    CreateDirectory "$SMPROGRAMS\MSP 2016"
    CreateShortcut "$SMPROGRAMS\MSP 2016\MSP 2016.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\msp.ico" 0
    CreateShortcut "$DESKTOP\MSP 2016.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\msp.ico" 0

    WriteRegStr HKCU "Software\MSP2016" "InstallDir" "$INSTDIR"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "oxvkarr"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
    WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
    ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
    IntFmt $0 "0x%08X" $0
    WriteRegDWORD HKCU "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
    Delete "$DESKTOP\MSP 2016.lnk"
    Delete "$SMPROGRAMS\MSP 2016\MSP 2016.lnk"
    RMDir "$SMPROGRAMS\MSP 2016"

    DeleteRegKey HKCU "${UNINST_KEY}"
    DeleteRegKey HKCU "Software\MSP2016"

    RMDir /r "$INSTDIR"
SectionEnd
