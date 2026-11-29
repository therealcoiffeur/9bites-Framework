# /usr/libexec/ssh-pkcs11-helper

```sh
eval "$(/usr/bin/ssh-agent -s -P '*')"
/usr/bin/ssh-add -s /tmp/provider.dylib
/usr/bin/ssh-agent -k
```

> The dylib must export `C_GetFunctionList`. The provider is loaded inside
> `ssh-pkcs11-helper`; `-P '*'` relaxes the isolated agent's provider path
> allowlist for this invocation.
