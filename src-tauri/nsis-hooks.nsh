!macro NSIS_HOOK_POSTINSTALL
  ${If} $NoShortcutMode <> 1
    SetShellVarContext current
    SetOutPath "$INSTDIR"
    CreateShortCut "$DESKTOP\SpecGraph-Monitor.lnk" "$INSTDIR\sgdemo.exe" "" "$INSTDIR\sgdemo.exe" 0
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  SetShellVarContext current
  Delete "$DESKTOP\SpecGraph-Monitor.lnk"
!macroend
