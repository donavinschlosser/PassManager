; PassManager Windows Installer v1.2.1
; NSIS script

!define APPNAME "PassManager"
!define APPVERSION "1.2.1"
!define APPNAMEANDVERSION "${APPNAME} ${APPVERSION}"
!define APPPUBLISHER "Donavin Schlosser"
!define APPURL "https://codeberg.org/donavinschlosser/PassManager"
!define APPICON "C:\Build\PassManager\PassManagerIcon.ico"

Name "${APPNAMEANDVERSION}"
BrandingText "${APPNAMEANDVERSION}"
OutFile "C:\Build\PassManager-Setup-v1.2.1.exe"
InstallDir "$PROGRAMFILES64\PassManager"
InstallDirRegKey HKLM "Software\${APPNAME}" "Install_Dir"
RequestExecutionLevel admin
Icon "${APPICON}"

; -- Pages --
Page license
Page components
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

; -- License --
LicenseData "C:\Build\PassManager\license.txt"

; -- Sections --
Section "PassManager (required)"
  SectionIn RO
  
  ; Set output path to the installation directory
  SetOutPath $INSTDIR
  
  ; Copy all files from the release directory (individual files)
  File "C:\Build\PassManager\release\PassManager.exe"
  File "C:\Build\PassManager\release\*.dll"
  File "C:\Build\PassManager\PassManagerIcon.ico"
  
  ; Copy Qt plugin subdirectories
  File /r "C:\Build\PassManager\release\generic"
  File /r "C:\Build\PassManager\release\iconengines"
  File /r "C:\Build\PassManager\release\imageformats"
  File /r "C:\Build\PassManager\release\networkinformation"
  File /r "C:\Build\PassManager\release\platforms"
  File /r "C:\Build\PassManager\release\styles"
  File /r "C:\Build\PassManager\release\tls"
  
  ; Copy data files
  File "C:\Build\PassManager\release\words.txt"
  File /r "C:\Build\PassManager\release\wordlists"
  
  ; Write uninstaller
  WriteUninstaller "$INSTDIR\uninstall.exe"
  
  ; Write registry keys
  WriteRegStr HKLM "Software\${APPNAME}" "Install_Dir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "DisplayName" "${APPNAMEANDVERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "Publisher" "${APPPUBLISHER}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "URLInfoAbout" "${APPURL}"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "NoRepair" 1
  
  ; Create Start Menu shortcuts
  CreateDirectory "$SMPROGRAMS\${APPNAME}"
  CreateShortCut "$SMPROGRAMS\${APPNAME}\${APPNAME}.lnk" "$INSTDIR\PassManager.exe" "" "$INSTDIR\PassManagerIcon.ico" 0
  CreateShortCut "$SMPROGRAMS\${APPNAME}\Uninstall.lnk" "$INSTDIR\uninstall.exe" "" "" 0
  
  ; Create Desktop shortcut
  CreateShortCut "$DESKTOP\${APPNAME}.lnk" "$INSTDIR\PassManager.exe" "" "$INSTDIR\PassManagerIcon.ico" 0
SectionEnd

Section "Start Menu Shortcut"
  CreateShortCut "$SMPROGRAMS\${APPNAME}\${APPNAME}.lnk" "$INSTDIR\PassManager.exe" "" "$INSTDIR\PassManagerIcon.ico" 0
SectionEnd

Section "Desktop Shortcut"
  CreateShortCut "$DESKTOP\${APPNAME}.lnk" "$INSTDIR\PassManager.exe" "" "$INSTDIR\PassManagerIcon.ico" 0
SectionEnd

; -- Uninstall Section --
Section "Uninstall"
  ; Remove files
  Delete "$INSTDIR\PassManager.exe"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$INSTDIR\words.txt"
  Delete "$INSTDIR\PassManagerIcon.ico"
  Delete "$INSTDIR\*.dll"
  
  ; Remove directories
  RMDir /r "$INSTDIR\wordlists"
  RMDir /r "$INSTDIR\generic"
  RMDir /r "$INSTDIR\iconengines"
  RMDir /r "$INSTDIR\imageformats"
  RMDir /r "$INSTDIR\networkinformation"
  RMDir /r "$INSTDIR\platforms"
  RMDir /r "$INSTDIR\styles"
  RMDir /r "$INSTDIR\tls"
  
  ; Remove shortcuts
  Delete "$SMPROGRAMS\${APPNAME}\${APPNAME}.lnk"
  Delete "$SMPROGRAMS\${APPNAME}\Uninstall.lnk"
  Delete "$DESKTOP\${APPNAME}.lnk"
  RMDir "$SMPROGRAMS\${APPNAME}"
  
  ; Remove registry keys
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}"
  DeleteRegKey HKLM "Software\${APPNAME}"
  
  ; Remove installation directory
  RMDir "$INSTDIR"
SectionEnd