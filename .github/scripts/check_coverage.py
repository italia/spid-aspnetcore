#!/usr/bin/env python3
"""Fails when the line coverage of the Cobertura reports is lower than the threshold.

usage: check_coverage.py <directory with coverage.cobertura.xml files> <threshold in percent>
"""
import pathlib
import sys
import xml.etree.ElementTree as ET


def main() -> int:
    directory = pathlib.Path(sys.argv[1])
    threshold = float(sys.argv[2])

    reports = sorted(directory.rglob("*cobertura.xml"))
    if not reports:
        print(f"No coverage report found in {directory}")
        return 1

    status = 0
    for report in reports:
        root = ET.parse(report).getroot()
        valid = int(root.get("lines-valid"))
        covered = int(root.get("lines-covered"))
        percent = 100.0 * covered / valid if valid else 0.0
        print(f"{report}: {percent:.1f}% lines ({covered}/{valid}), threshold {threshold:.0f}%")
        if percent < threshold:
            status = 1

    if status:
        print("Coverage is lower than the threshold")
    return status


if __name__ == "__main__":
    sys.exit(main())
