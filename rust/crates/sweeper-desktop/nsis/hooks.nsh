!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    ; Under perMachine installMode, SetShellVarContext is "all" so $APPDATA resolves to %ProgramData%.
    RmDir /r "$APPDATA\SweeperWin"
    SetShellVarContext current
    RmDir /r "$APPDATA\SweeperWin"
    SetShellVarContext all
  ${EndIf}
!macroend
