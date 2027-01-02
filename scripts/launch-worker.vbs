Option Explicit

Dim fso, shell, scriptDir, psScript, argsStr, i, arg, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
psScript = fso.BuildPath(scriptDir, "start-windows.ps1")

argsStr = ""
For i = 0 To WScript.Arguments.Count - 1
    arg = WScript.Arguments(i)
    If InStr(arg, " ") > 0 Or InStr(arg, vbTab) > 0 Then
        argsStr = argsStr & " """ & Replace(arg, """", """""") & """"
    Else
        argsStr = argsStr & " " & arg
    End If
Next

cmd = "powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & psScript & """" & argsStr
shell.Run cmd, 0, False
