# /usr/bin/openssl

```sh
/usr/bin/printf 'GET /artifact.bin HTTP/1.0\r\nHost: example.com\r\n\r\n' | /usr/bin/openssl s_client -quiet -connect example.com:443 -servername example.com > /tmp/artifact.http
```

> The output includes HTTP response headers. This minimal composition does not
> follow redirects or decode chunked transfer encoding.
