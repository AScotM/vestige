# Vestige

Debian package forensic engine. GPLv3.

## Build

Install Rust and Cargo, then run the following commands from the project directory:

```sh
cargo fmt
cargo build --release
cargo test
```

The release executable is available at `./target/release/vestige`. No system package changes are performed by Vestige.

## Usage

```sh
./target/release/vestige scan
sudo ./target/release/vestige audit
sudo ./target/release/vestige timeline --days 30
./target/release/vestige inspect openssl
sudo ./target/release/vestige verify openssl
./target/release/vestige repositories
./target/release/vestige owner /usr/bin/ssh
./target/release/vestige baseline --output baseline.json
./target/release/vestige compare baseline.json
./target/release/vestige scan --json
./target/release/vestige timeline --jsonl
./target/release/vestige --root /mnt/evidence scan
```

Inventory includes non-installed dpkg records. Verification streams MD5 and SHA-256 for regular files recorded in package md5sums metadata. Audit reports discrepancies and abnormal package states. Timeline reads dpkg and APT history logs, including gzip rotations. Repository observations are textual heuristics, not a complete APT policy evaluation. Ownership is exact recorded path matching. Baselines contain package inventory only, use exclusive creation with mode 0600, and do not overwrite existing files.

## Evidence limitations

Local checksums are not independent authenticity evidence; conffiles and files without recorded hashes are not comprehensively verified. SHA-256 describes current content, not a trusted reference. Logs are merged chronologically, not transaction-correlated. No downgrade classification, term.log analysis, backup reconstruction, or untracked file discovery yet. Repository output may contain private URLs or credentials; do not publish raw output. Metadata reads are capped at 128 MiB per file, hashes at 512 MiB per file. Audit may be slow. Offline roots should be trusted, immutable, read-only mounts: canonicalization rejects ordinary symlink escapes but is not a race-proof sandbox. Live scans are not atomic and file changes may evade detection. Reading can affect access times. Snapshot writes are exclusive but not atomic. Warnings indicate incomplete evidence; successful exit does not imply a clean system. Rust/Cargo unavailable in authoring environment; compilation and tests not verified.
