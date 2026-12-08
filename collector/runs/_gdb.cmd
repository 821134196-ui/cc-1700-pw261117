set pagination off
set confirm off
set width 0
set $n = 0
break *0x4018c0
commands
silent
set $n = $n + 1
printf "CP seq=%d id=%d shared=%d idx=%d slot=%d has=%d value=%d\n", $n, *(int*)0x4a5b24, *(int*)0x4a5b28, *(int*)0x4a5b2c, *(int*)0x4a5b30, *(int*)0x4a5b34, *(int*)0x4a5b38
printf "VALS %d %d %d %d %d %d %d %d %d\n", ((int*)0x4a5b60)[0], ((int*)0x4a5b60)[1], ((int*)0x4a5b60)[2], ((int*)0x4a5b60)[3], ((int*)0x4a5b60)[4], ((int*)0x4a5b60)[5], ((int*)0x4a5b60)[6], ((int*)0x4a5b60)[7], ((int*)0x4a5b60)[8]
continue
end
run
