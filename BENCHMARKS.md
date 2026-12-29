# WSL 2 benchmark

Fresh, checksum-verified x64 images on one Windows 11 host (build 26200, WSL 3.0.3). Lower is smaller or faster. This is a snapshot, **not** a performance guarantee or a measurement of the latest builds.

| Image | Download MiB | Root disk MiB | Process PSS MiB | Restart ms | Warm ms |
|---|---:|---:|---:|---:|---:|
| Slim Core 0.1.0 | 63.2 | 166.9 | 1.7 | 994 | 816 |
| Debian WSL 1.26.0.0 | 85.1 | 252.1 | 44.5 | 2423 | 778 |
| Ubuntu 24.04.5 WSL | 371.0 | 1312.3 | 114.5 | 5324 | 891 |

Slim Core used less disk and process memory than the official Debian image and restarted faster in this run. Debian's warm launch was slightly faster. The distributions ship different default services and packages.

## Method

Run from another WSL distro with Windows interop enabled. Use only trusted, verified archives. [Microsoft's catalog](https://github.com/microsoft/WSL/blob/master/distributions/DistributionInfo.json) lists official downloads and hashes.

```sh
python3 benchmark.py Core.wsl Debian.wsl Ubuntu.wsl
```

[The script](benchmark.py) imports each archive into a uniquely named temporary WSL 2 distribution, runs as root without interactive setup, and unregisters only that temporary distribution. It warms up once, then terminates and relaunches that distro five times. Other distros and the shared VM stay running. Times measure the end-to-end `wsl.exe` call from WSL to `/bin/true`, including interop overhead. Warm means an immediate second invocation. Restart does **not** mean cold VM boot.

RAM is the sum of process proportional set sizes from `/proc/*/smaps_rollup` four seconds after the second command, including measurement processes. It excludes kernel and VM overhead and is not Windows Task Manager memory. Disk is `du -sx -B1 /` after the trials, not allocated VHDX size. Values are medians of five samples except disk and download size.

## Raw samples

```text
Core    PSS 1.7 1.7 1.8 1.8 1.7        restart 1111 1916 994 845 923     warm 785 1033 820 792 816
Debian  PSS 44.1 44.1 44.5 44.5 45.2   restart 2423 2835 3183 2364 2331  warm 778 995 944 710 665
Ubuntu  PSS 113.7 114.8 114.4 114.5 115.8  restart 5558 4564 4723 5549 5324  warm 1053 891 914 765 792
```
