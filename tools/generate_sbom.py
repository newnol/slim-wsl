#!/usr/bin/env python3
"""Generate SBOM (Software Bill of Materials) for slim WSL images.

Extracts package lists from built .wsl images and generates:
  - SPDX JSON format
  - CycloneDX JSON format
  - Simple CSV for spreadsheet import

Usage:
  python3 tools/generate_sbom.py dist/Slim-Core-0.3.0-amd64.wsl
  python3 tools/generate_sbom.py dist/*.wsl --output sbom/

Requirements:
  - syft (https://github.com/anchore/syft) for automatic SBOM generation
  - Or uses dpkg-query output parsing as fallback
"""

import argparse
import csv
import json
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def extract_rootfs(wsl_path: Path, dest: Path) -> Path | None:
    """Extract the rootfs from a .wsl file (which is a tar archive)."""
    with tempfile.TemporaryDirectory() as tmp:
        try:
            with tarfile.open(wsl_path) as tar:
                tar.extractall(tmp, filter="data")
        except Exception as e:
            print(f"  Error extracting {wsl_path}: {e}", file=sys.stderr)
            return None

        # Find the rootfs tar inside
        for item in Path(tmp).rglob("*"):
            if item.is_file() and item.suffix in (".tar", ".gz", ".xz"):
                rootfs_dest = dest / "rootfs.tar"
                rootfs_dest.write_bytes(item.read_bytes())
                return rootfs_dest

        # Maybe the .wsl IS the rootfs tar
        return wsl_path


def get_packages_from_rootfs(rootfs_path: Path) -> list[dict]:
    """Extract package list from a rootfs tar using dpkg status file."""
    packages = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            with tarfile.open(rootfs_path) as tar:
                # Find and extract dpkg status
                for member in tar.getmembers():
                    if member.name.endswith("var/lib/dpkg/status"):
                        tar.extract(member, tmp, filter="data")
                        status_path = Path(tmp) / member.name
                        packages = parse_dpkg_status(status_path)
                        break
        except Exception as e:
            print(f"  Error reading rootfs: {e}", file=sys.stderr)
    return packages


def parse_dpkg_status(status_path: Path) -> list[dict]:
    """Parse Debian dpkg status file into package list."""
    packages = []
    current = {}

    for line in status_path.read_text().splitlines():
        if not line.strip():
            if current.get("Package"):
                packages.append(current)
            current = {}
            continue

        if line.startswith(" "):
            # Continuation line
            continue

        if ": " in line:
            key, value = line.split(": ", 1)
            current[key] = value

    if current.get("Package"):
        packages.append(current)

    return packages


def generate_spdx(packages: list[dict], image_name: str, output_path: Path):
    """Generate SPDX JSON SBOM."""
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"slim-wsl-{image_name}",
        "documentNamespace": f"https://github.com/newnol/slim-wsl/sbom/{image_name}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).isoformat(),
            "creators": ["Tool: slim-sbom-generator"],
        },
        "packages": []
    }

    for pkg in packages:
        name = pkg.get("Package", "unknown")
        version = pkg.get("Version", "unknown")
        sbom["packages"].append({
            "SPDXID": f"SPDXRef-pkg-{name}",
            "name": name,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "description": pkg.get("Description", "")[:200],
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:deb/debian/{name}@{version}"
            }]
        })

    output_path.write_text(json.dumps(sbom, indent=2))
    print(f"  SPDX: {output_path} ({len(packages)} packages)")


def generate_cyclonedx(packages: list[dict], image_name: str, output_path: Path):
    """Generate CycloneDX JSON SBOM."""
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"name": "slim-sbom-generator"}],
            "component": {
                "type": "application",
                "name": f"slim-wsl-{image_name}",
                "version": "1.0"
            }
        },
        "components": []
    }

    for pkg in packages:
        name = pkg.get("Package", "unknown")
        version = pkg.get("Version", "unknown")
        sbom["components"].append({
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:deb/debian/{name}@{version}",
            "description": pkg.get("Description", "")[:200]
        })

    output_path.write_text(json.dumps(sbom, indent=2))
    print(f"  CycloneDX: {output_path} ({len(packages)} packages)")


def generate_csv(packages: list[dict], image_name: str, output_path: Path):
    """Generate CSV package list."""
    with open(output_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Package", "Version", "Architecture", "Status", "Description"])
        for pkg in packages:
            writer.writerow([
                pkg.get("Package", ""),
                pkg.get("Version", ""),
                pkg.get("Architecture", ""),
                pkg.get("Status", ""),
                pkg.get("Description", "")[:100]
            ])
    print(f"  CSV: {output_path} ({len(packages)} packages)")


def generate_with_syft(target_path: Path, output_dir: Path, image_name: str) -> bool:
    """Generate SBOM using syft if available."""
    try:
        subprocess.run(["syft", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False

    print(f"  Using syft for {image_name}...")
    spdx_path = output_dir / f"{image_name}.spdx.json"
    cdx_path = output_dir / f"{image_name}.cdx.json"

    subprocess.run([
        "syft", str(target_path),
        "--output", f"spdx-json={spdx_path}",
        "--output", f"cyclonedx-json={cdx_path}"
    ], check=True)

    print(f"  SPDX: {spdx_path}")
    print(f"  CycloneDX: {cdx_path}")
    return True


def main():
    parser = argparse.ArgumentParser(description="Generate SBOM for slim WSL images")
    parser.add_argument("images", nargs="+", help="Path to .wsl image files")
    parser.add_argument("--output", "-o", default="sbom", help="Output directory")
    parser.add_argument("--format", choices=["all", "spdx", "cyclonedx", "csv"],
                        default="all", help="Output format")
    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    for image_path in args.images:
        image = Path(image_path)
        if not image.exists():
            print(f"  Skip: {image} not found", file=sys.stderr)
            continue

        image_name = image.stem
        print(f"\nProcessing: {image_name}")

        # Try syft first
        if generate_with_syft(image, output_dir, image_name):
            continue

        # Fallback: extract and parse manually
        print(f"  syft not available, using manual extraction...")
        with tempfile.TemporaryDirectory() as tmp:
            rootfs = extract_rootfs(image, Path(tmp))
            if rootfs:
                packages = get_packages_from_rootfs(rootfs)
                if packages:
                    if args.format in ("all", "spdx"):
                        generate_spdx(packages, image_name, output_dir / f"{image_name}.spdx.json")
                    if args.format in ("all", "cyclonedx"):
                        generate_cyclonedx(packages, image_name, output_dir / f"{image_name}.cdx.json")
                    if args.format in ("all", "csv"):
                        generate_csv(packages, image_name, output_dir / f"{image_name}.csv")
                else:
                    print(f"  No packages found in {image_name}", file=sys.stderr)

    print(f"\nSBOM generation complete. Output: {output_dir}")


if __name__ == "__main__":
    main()
