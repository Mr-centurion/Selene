Output docs/demo.gif
Set Shell "zsh"
Set FontSize 16
Set Width 1100
Set Height 650
Set Padding 20

Hide
Type "precmd_functions=() && export PS1='$ ' PROMPT='$ ' RPROMPT='' && clear"
Enter
Sleep 500ms
Show

Type "node dist/cli.js scan corpus/malicious/tools/poisoned-hinglish.json"
Enter
Sleep 4s

Type "clear"
Enter
Sleep 300ms

Type "node dist/cli.js scan corpus/malicious/configs/trifecta-github-fs-slack.json"
Enter
Sleep 4s
