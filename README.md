# BombForge

Recursive zip archive bomb builder and analyzer written in Rust.

> **Use only to test archive-handling defenses on your own systems** (your
> archivers, antivirus, scanners). Never expand a bomb to disk.

## What it does

- **Build**: nested zip layers around a zeros payload, with configurable
  depth and inner size.
- **Encrypt**: each layer can be ZipCrypto (traditional PKWARE) or WinZip
  AES-256 (AE-2), with one password for all layers or a per-layer list.
- **Analyze**: walk an existing archive without expanding it fully, with a
  per-layer byte cap; also parse the central directory to report entry count,
  total declared size, overlapping entries (the non-recursive "quote overlap"
  bomb technique) and Zip64 markers.
- **Extract**: optionally expand and verify the innermost payload.

## CLI

```
bombforge [-l layers] [-s inner_size] [-o out.zip] [--password PW]
          [--passwords outer,mid,inner] [--enc zipcrypto|aes]
bombforge --analyze <file.zip> [--extract] [--cap bytes]
          [--password PW] [--passwords outer,mid,inner]
```

| Option | Meaning |
|---|---|
| `-l, --layers` | number of nested layers (default 3) |
| `-s, --inner-size` | innermost payload size in bytes (default 1 MiB of zeros) |
| `-o, --output` | output archive (default `42.zip`) |
| `--analyze` | analyze an existing archive |
| `--extract` | with `--analyze`: expand and verify the innermost payload |
| `--cap` | maximum bytes expanded per layer (default 256 MiB) |
| `--password` | password for every encrypted layer |
| `--passwords` | per-layer passwords, outermost first (a short list cycles) |
| `--enc` | layer encryption when building: `none` (default), `zipcrypto`, `aes` |

A wrong or missing password stops the analysis and is reported; reading
AES-128/192 is supported even though only AES-256 is written.

## Analyzer output

```
file      : test.zip
disk size : 42374 bytes
layers    : 0
encrypted : 0 layer(s)
inner size: 42374 bytes
entries   : 250
declared  : 5461307620 bytes
overlap   : yes (entries share data)
ratio     : 128883.5x
truncated : no
```

`overlap` marks archives where several entries point at overlapping
compressed data: a single layer that still expands enormously.

## Build

Windows:

```powershell
.\build.ps1
```

Linux / macOS:

```bash
cargo build --release
```

## Tests

```bash
cargo test --release
```

12 unit tests: build/analyze/extract, cap, deep nesting, errors, non-zip
input, ZipCrypto and AES-256 chains, wrong password, per-layer passwords.

## Limitations

- Single chain (one file per layer) for the recursive walk; multi-entry
  bombs are summarized from the central directory (declared size, overlap)
  rather than expanded entry by entry.
- Deflate only.
- Encryption: ZipCrypto and WinZip AES (AES-256 written; AES-128/192 read).
- Zip64 entries are reported as a marker but not fully expanded.

## License

GPL-3.0-or-later.
