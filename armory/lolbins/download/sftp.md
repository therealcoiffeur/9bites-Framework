# /usr/bin/sftp

```sh
/usr/bin/sftp -b - user@example.com <<'EOF'
get /remote/path/artifact.bin /tmp/artifact.bin
EOF
```

> Batch mode normally requires non-interactive authentication, such as an SSH
> key.
