# /usr/bin/ssh-keygen

```sh
/usr/bin/ssh-keygen -D /tmp/provider.dylib
```

> The dylib must export the PKCS#11 entry point `C_GetFunctionList`. Its
> initializer executes when the provider is loaded.
