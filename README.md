![alt-text](Captures/logo.png)

# 9bites Framework

9bites Framework is a dependency-free Python3 tool for macOS security
research. This project is separate from `9bites.py` (the standalone exploit
compilation script).

> Use this software only on systems and data you own or are explicitly
> authorized to test.

The 9bites Framework operates as a CLI, a module and a library.

## Development

Quick start:

```bash
python3 9bites_framework.py list
python3 9bites_framework.py run auxiliary/recon/get_current_user
python3 9bites_framework.py run auxiliary/recon/get_current_user output=true
```

## Deployment

`build.py` compiles every runtime source before packaging and includes only the
entry points and Python sources below `lib/` and `modules/`.

<u>On the development machine:</u>

```bash
mkdir -p /private/tmp/builds/
python3 build.py /private/tmp/builds/9bites_framework.pyz
```

<u>On the test machine:</u>

```bash
python3 9bites_framework.pyz
```