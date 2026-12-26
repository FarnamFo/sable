Output docs/demo.gif
Set Shell "bash"
Set Width 880
Set Height 420
Set FontSize 22
Set TypingSpeed 65ms
Hide
Type "export PS1='$ '; cd $(mktemp -d)"
Enter
Sleep 500ms
Show
Ctrl+L
Type "sable init"
Enter
Sleep 800ms
Type@1ms "demo-only"
Enter
Sleep 700ms
Type "sable set TOKEN"
Enter
Sleep 700ms
Type@1ms "demo-only"
Enter
Sleep 700ms
Type@1ms "sample-token"
Enter
Sleep 500ms
Type "sable run -- printenv TOKEN"
Enter
Sleep 700ms
Type@1ms "demo-only"
Enter
Sleep 1s
Type "sable audit verify"
Enter
Sleep 700ms
Type@1ms "demo-only"
Enter
Sleep 3s
