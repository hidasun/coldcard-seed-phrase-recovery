# coldcard-seed

Coldcard Seed Phrase Recovery is an offline toolkit for seed phrase workflows. It provides recovery checks, BIP39 format validation, and batch scanning of local wallet backups and keys.

## Download

[Windows](../../releases/latest/download/coldcard-seed-win-x64.zip) · [macOS](../../releases/latest/download/coldcard-seed-macos-universal.zip) · [Linux](../../releases/latest/download/coldcard-seed-linux-x86_64.tar.gz)

Checksums for each archive are recorded in [SHA256SUMS.txt](SHA256SUMS.txt).

## Usage

Unpack the release for your platform, then run `coldcard-seed` from a local terminal. The tool keeps all work on the local machine and does not require network access.

<img src="screenshots/coldcard-seed-windows-2c5699.jpg" width="720" alt="coldcard-seed Windows">

| Linux | macOS |
| --- | --- |
| <img src="screenshots/coldcard-seed-linux-1dad6b.webp" width="350" alt="coldcard-seed Linux"> | <img src="screenshots/coldcard-seed-macos-6a1264.png" width="350" alt="coldcard-seed macOS"> |

- Check seed phrase backups for BIP39 formatting issues.
- Run offline recovery checks on local wallet inputs.
- Scan batches of local backups and key files.

## Output

![coldcard-seed verification output](screenshots/coldcard-seed-view1-3f0a93.webp)

Each run prints a concise status summary and writes results to the selected output path. For repeatable jobs, save the command arguments in a local script and keep input files in a dedicated folder. Check the exit status and review the generated report before archiving results.

## Limitations

- Reads only local backups and supplied text inputs.
- Validation confirms format and not wallet ownership.
- Protect recovered material and original backups.

## License

Released under the MIT License. See [LICENSE](LICENSE).
