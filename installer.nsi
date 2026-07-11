; PassManager Windows Installer v1.2.1
; NSIS script

!define APPNAME "PassManager"
!define APPVERSION "1.2.1"
!define APPNAMEANDVERSION "${APPNAME} ${APPVERSION}"
!define APPPUBLISHER "Donavin Schlosser"
!define APPURL "https://codeberg.org/donavinschlosser/PassManager"
!define APPICON "C:\Users\Kristopher\Desktop\Passmanager\PassManagerIcon.ico"

Name "${APPNAMEANDVERSION}"
BrandingText "${APPNAMEANDVERSION}"
OutFile "C:\Users\Kristopher\Desktop\Passmanager\PassManager-Setup-v1.2.1.exe"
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
LicenseData "C:\Users\Kristopher\Desktop\Passmanager\license.txt"

; -- Sections --
Section "PassManager (required)"
  SectionIn RO
  
  SetOutPath $INSTDIR
  
  File "C:\Users\Kristopher\Desktop\Passmanager\release\PassManager.exe"
  File "C:\Users\Kristopher\Desktop\Passmanager\release\*.dll"
  File "C:\Users\Kristopher\Desktop\Passmanager\PassManagerIcon.ico"
  
  File /r "C:\Users\Kristopher\Desktop\Passmanager\release\generic"
  File /r "C:\Users\Kristopher\Desktop\Passmanager\release\imageformats"
  File /r "C:\Users\Kristopher\Desktop\Passmanager\release\networkinformation"
  File /r "C:\Users\Kristopher\Desktop\Passmanager\release\platforms"
  File /r "C:\Users\Kristopher\Desktop\Passmanager\release\styles"
  File /r "C:\Users\Kristopher\Desktop\Passmanager\release\tls"
  
  File "C:\Users\Kristopher\Desktop\Passmanager\release\words.txt"
  File /r "C:\Users\Kristopher\Desktop\Passmanager\release\wordlists"
  
  WriteUninstaller "$INSTDIR\uninstall.exe"
  
  WriteRegStr HKLM "Software\${APPNAME}" "Install_Dir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "DisplayName" "${APPNAMEANDVERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "Publisher" "${APPPUBLISHER}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "URLInfoAbout" "${APPURL}"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "NoRepair" 1
  
  CreateDirectory "$SMPROGRAMS\${APPNAME}"
  CreateShortCut "$SMPROGRAMS\${APPNAME}\${APPNAME}.lnk" "$INSTDIR\PassManager.exe" "" "$INSTDIR\PassManagerIcon.ico" 0
  CreateShortCut "$SMPROGRAMS\${APPNAME}\Uninstall.lnk" "$INSTDIR\uninstall.exe" "" "" 0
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
  Delete "$INSTDIR\PassManager.exe"
  Delete "$INSTDIR\uninstall.exe"
  Delete "$INSTDIR\words.txt"
  Delete "$INSTDIR\PassManagerIcon.ico"
  Delete "$INSTDIR\*.dll"
  
  RMDir /r "$INSTDIR\wordlists"
  RMDir /r "$INSTDIR\generic"
  RMDir /r "$INSTDIR\imageformats"
  RMDir /r "$INSTDIR\networkinformation"
  RMDir /r "$INSTDIR\platforms"
  RMDir /r "$INSTDIR\styles"
  RMDir /r "$INSTDIR\tls"
  
  Delete "$SMPROGRAMS\${APPNAME}\${APPNAME}.lnk"
  Delete "$SMPROGRAMS\${APPNAME}\Uninstall.lnk"
  Delete "$DESKTOP\${APPNAME}.lnk"
  RMDir "$SMPROGRAMS\${APPNAME}"
  
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}"
  DeleteRegKey HKLM "Software\${APPNAME}"
  
  RMDir "$INSTDIR"
SectionEnd
