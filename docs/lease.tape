Output docs/lease.gif
Set Shell "bash"
Set Width 1010
Set Height 550
Set FontSize 21
Set TypingSpeed 42ms
Set Framerate 12
Hide
Type "export PS1='$ '; cd $XDG_RUNTIME_DIR; TIMEFORMAT='Elapsed  %3R seconds'"
Enter
Sleep 700ms
Show
Ctrl+L
Type "sable status"
Enter
Sleep 700ms
Type "time sable run --lease pg:app_rw --ttl 10s -- ./psql-demo"
Enter
Sleep 11s
Type "sable leases ls"
Enter
Sleep 2600ms
