# /usr/bin/tftp

```sh
/usr/bin/tftp example.com <<'EOF'
mode binary
get artifact.bin /tmp/artifact.bin
quit
EOF
```

> TFTP normally uses UDP port 69 and provides neither transport encryption nor
> server authentication.
