# /usr/bin/hdiutil

```sh
/usr/bin/hdiutil convert https://example.com/image.dmg -format UDRO -o /tmp/image.dmg
```

> This vector is specific to supported disk-image formats. Remote servers may
> need to support HTTP range requests. The command works on macOS 27.2.1 but
> emits a deprecation warning recommending `diskutil image create from`.
